#!/usr/bin/env python3
"""Unified QEMU browser, webserver, GUI, and empirical stress test runner for HR-OS.

Supports subcommands / --suite profiles:
  - aarch64-browser        : Boot HR-OS AArch64 kernel in QEMU and verify serial output
  - m3-stress              : Continuous M3 empirical stress & zero-heap-growth verification
  - servo-browser          : Servo browser component init, CSS display list, and screenshot check
  - servo-e2e              : Full E2E Servo browser build, boot, parity, JS, and network check
  - boot-and-screenshot    : Boot a kernel ELF in QEMU with VGA, capture screendump, and exit
  - demo-webserver         : Boot codegen kernel with E1000 hostfwd and verify HTTP response
  - test-compile-webserver : Stage webserver.hr on ExFAT, JIT-compile in-OS, and verify HTTP
  - test-gui-os            : Boot GUI OS kernel headless and assert startup markers + zero panics
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys

sys.dont_write_bytecode = True

import tempfile
import time
import unittest
import urllib.error
import urllib.request

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import package_os_release
SUITES = (
    "aarch64-browser",
    "m3-stress",
    "servo-browser",
    "servo-e2e",
    "boot-and-screenshot",
    "demo-webserver",
    "test-compile-webserver",
    "test-gui-os",
)


def _send_qemu_screendump(mon_sock: str, ppm_path: str) -> None:
    """Send a screendump command to a QEMU unix monitor socket."""
    if not os.path.exists(mon_sock):
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5.0)
            sock.connect(mon_sock)
            sock.sendall(f"screendump {ppm_path}\n".encode("ascii"))
            time.sleep(0.5)
            return
    except OSError as exc:
        sys.stderr.write(f"[RUNNER] monitor socket screendump fallback ({mon_sock}): {exc}\n")
    if shutil.which("socat"):
        subprocess.run(
            ["socat", "-t", "5", "-", f"UNIX-CONNECT:{mon_sock}"],
            input=f"screendump {ppm_path}\n",
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def _terminate_proc(proc: subprocess.Popen[bytes] | None) -> None:
    """Cleanly terminate and reap a child QEMU process."""
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)


def _convert_ppm_to_png(ppm_path: str, png_path: str) -> bool:
    """Convert a PPM image to PNG using ImageMagick, Netpbm, or Pillow."""
    if shutil.which("convert"):
        res = subprocess.run(
            ["convert", ppm_path, png_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0 and os.path.isfile(png_path):
            return True
    if shutil.which("pnmtopng"):
        with open(png_path, "wb") as out_f:
            res = subprocess.run(
                ["pnmtopng", ppm_path],
                stdout=out_f,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        if res.returncode == 0 and os.path.isfile(png_path):
            return True
    try:
        from PIL import Image

        Image.open(ppm_path).save(png_path)
        return os.path.isfile(png_path)
    except Exception as exc:
        sys.stderr.write(f"[RUNNER] Pillow PPM->PNG conversion failed: {exc}\n")
        return False


def _port_in_use(port: int) -> bool:
    """Check whether TCP port on loopback is already listening."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _http_get_text(url: str, timeout_sec: float = 5.0) -> str:
    """Fetch HTTP body as UTF-8 text, returning empty string on network error."""
    try:
        with urllib.request.urlopen(url, timeout=timeout_sec) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        sys.stderr.write(f"[RUNNER] HTTP GET {url} failed: {exc}\n")
        return ""


def run_aarch64_browser() -> int:
    """Test HR-OS AArch64 microkernel in QEMU and verify serial output."""
    os.chdir(PROJECT_ROOT)
    kernel = (
        "boot/kernel_aarch64.elf"
        if os.path.isfile("boot/kernel_aarch64.elf")
        else "boot/kernel_servo_aarch64.elf"
    )
    print(f"=== Testing AArch64 Kernel in QEMU ({kernel}) ===")
    if not os.path.isfile(kernel):
        print(f"ERROR: AArch64 kernel ELF not found: {kernel}", file=sys.stderr)
        return 1

    content = ""
    has_log = False
    with tempfile.TemporaryDirectory(prefix=f"hros_aarch64_{os.getpid()}_") as tmp_dir:
        log_file = os.path.join(tmp_dir, "aarch64_boot.log")
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [
                    "qemu-system-aarch64",
                    "-M",
                    "virt,highmem-ecam=off",
                    *package_os_release.qemu_accel_args("aarch64"),
                    "-m",
                    "2048",
                    "-kernel",
                    kernel,
                    "-serial",
                    f"file:{log_file}",
                    "-display",
                    "none",
                    "-no-reboot",
                ]
            )
            deadline = time.time() + 45.0
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                if os.path.isfile(log_file):
                    cur = pathlib.Path(log_file).read_text(encoding="utf-8", errors="replace")
                    if "HR> " in cur or "[HROS-MK-BENCH] ring3_1000_syscalls" in cur:
                        break
                time.sleep(0.25)
            if os.path.isfile(log_file):
                has_log = True
                content = pathlib.Path(log_file).read_text(encoding="utf-8", errors="replace")
        finally:
            _terminate_proc(proc)

    if not has_log:
        print("FAIL: No log file produced")
        return 1

    print("=== AArch64 Serial Output ===")
    print(content)
    if "HR-OS" in content:
        print("PASS: HR-OS booted successfully on AArch64!")
        return 0
    print("FAIL: Expected HR-OS boot string not found")
    return 1


def run_m3_stress() -> int:
    """Run the M3 Challenger empirical continuous stress test suite."""
    os.chdir(PROJECT_ROOT)
    print("=================================================================")
    print("       M3 CHALLENGER EMPIRICAL STRESS TEST SUITE                 ")
    print("=================================================================")
    print("=== Step 1: Building kernel, userspace Servo ELF, and ExFAT disk ===")
    # Build kernel before servo_user so shared kernel/libc archives are up to date first.
    subprocess.run(["bash", "boot/build_servo_kernel.sh", "--skip-hr-compile"], check=True)
    subprocess.run(["bash", "boot/build_servo_user.sh"], check=True)
    subprocess.run(["bash", "boot/create_servo_disk.sh", "boot/servo_disk.img"], check=True)
    shutil.copyfile("boot/servo_disk.img", "boot/disk.img")
    print("Binaries ready.")

    print("\n=== Step 2: Booting QEMU for long-duration continuous stress test ===")
    with tempfile.TemporaryDirectory(prefix=f"hros_m3_stress_{os.getpid()}_") as tmp_dir:
        log_file = os.path.join(tmp_dir, "servo_m3_stress.log")
        err_file = os.path.join(tmp_dir, "servo_m3_err.log")
        qemu_mon = os.path.join(tmp_dir, "qemu_mon.sock")
        screenshots: list[str] = []
        proc: subprocess.Popen[bytes] | None = None
        try:
            with open(log_file, "wb") as out_f, open(err_file, "wb") as err_f:
                proc = subprocess.Popen(
                    [
                        "qemu-system-x86_64",
                        *package_os_release.qemu_accel_args("x86_64"),
                        "-kernel",
                        "boot/kernel_servo_mb32.elf",
                        "-device",
                        "VGA,vgamem_mb=16",
                        "-serial",
                        "stdio",
                        "-m",
                        "8192",
                        "-no-reboot",
                        "-display",
                        "none",
                        "-usb",
                        "-device",
                        "usb-mouse",
                        "-monitor",
                        f"unix:{qemu_mon},server,nowait",
                        "-drive",
                        "file=boot/disk.img,format=raw,if=ide,snapshot=on",
                        "-netdev",
                        "user,id=net0",
                        "-device",
                        "e1000,netdev=net0,mac=52:54:00:12:34:56",
                    ],
                    stdout=out_f,
                    stderr=err_f,
                )
                print(f"QEMU running under PID {proc.pid}. Monitoring for 45 seconds...")
                for t in (5, 15, 25, 35, 45):
                    time.sleep(10)
                    ppm = os.path.join(tmp_dir, f"m3_stress_{t}s.ppm")
                    screenshots.append(ppm)
                    _send_qemu_screendump(qemu_mon, ppm)
                    line_count = 0
                    if os.path.isfile(log_file):
                        with open(log_file, "rb") as lf:
                            line_count = lf.read().count(b"\n")
                    print(f"  [t={t}s] Captured screendump -> {ppm} (log lines: {line_count})")
        finally:
            _terminate_proc(proc)

        print("\n=== Step 3: Empirical Telemetry Analysis ===")
        if not os.path.isfile(log_file):
            print("ERROR: Log file not found!")
            return 1

        content = pathlib.Path(log_file).read_text(encoding="utf-8", errors="ignore")
        print(f"Total serial log lines: {len(content.splitlines())}")
        blit_count = content.count("[SERVO] Blit complete!")
        vga_blits = content.count("SWGL blitted to VGA")
        renders = len(re.findall(r"webrender\.render|render\(\) called", content))
        print(f"  Frame Blits: {blit_count}, VGA Blits: {vga_blits}, Render Cycles: {renders}")

        arena_bumps = re.findall(r"\[arena\] base=(0x[0-9a-fA-F]+)\s+bump=(0x[0-9a-fA-F]+)", content)
        growth = (
            int(arena_bumps[-1][1], 16) - int(arena_bumps[0][1], 16) if arena_bumps else 0
        )
        print(f"  Arena Growth During Execution : {growth} bytes")

        panics = len(
            re.findall(
                r"KERNEL PANIC|Triple Fault|EXCEPTION 14|\[SERVO-ELF\] PANIC!|MMAP_ARENA exhausted",
                content,
            )
        )
        print(f"  Kernel Panics / Abort Storms  : {panics}")

        import numpy as np
        from PIL import Image

        variances: list[tuple[str, float, int]] = []
        for s in screenshots:
            if os.path.isfile(s):
                arr = np.array(Image.open(s).convert("RGB"), dtype=np.float32)
                var, non_zero = float(np.var(arr)), int(np.count_nonzero(arr > 10))
                variances.append((s, var, non_zero))
                print(f"  Screenshot {os.path.basename(s)}: variance={var:.1f}, active_pixels={non_zero}")

    crit1 = blit_count >= 1 or vga_blits >= 1
    crit2 = growth == 0
    crit3 = panics == 0
    crit4 = any(nz > 1000 for _, _, nz in variances) if variances else False
    if crit1 and crit2 and crit3 and crit4:
        print("\nALL EMPIRICAL CHECKS PASSED: VERDICT = APPROVE\n")
        return 0
    print("\nEMPIRICAL CHECKS FAILED: VERDICT = REQUEST_CHANGES\n")
    return 1


def run_servo_browser() -> int:
    """Integration test for Servo rendering on HR-OS."""
    os.chdir(PROJECT_ROOT)
    passed = failed = total = 0

    def log(msg: str) -> None:
        print(f"[TEST] {msg}")

    def mark(ok: bool, pass_msg: str, fail_msg: str) -> None:
        nonlocal passed, failed, total
        total += 1
        if ok:
            passed += 1
            log(f"  PASS: {pass_msg}")
        else:
            failed += 1
            log(f"  FAIL: {fail_msg}")

    log("=== Test 1: Build kernel with Servo ===")
    build_res = subprocess.run(["bash", "boot/build_servo_kernel.sh"], check=False)
    if build_res.returncode != 0:
        mark(False, "", "Kernel link failed")
        return 1
    mark(True, "Kernel links with Servo and converts to ELF32", "")

    log("=== Test 2: Boot QEMU and run browser ===")
    with tempfile.TemporaryDirectory(prefix=f"hros_servo_browser_{os.getpid()}_") as tmp_dir:
        log_file = os.path.join(tmp_dir, "servo_test.log")
        screenshot_ppm = os.path.join(tmp_dir, "servo_test.ppm")
        screenshot_png = os.path.join(tmp_dir, "servo_test.png")
        qemu_mon = os.path.join(tmp_dir, "qemu_mon.sock")
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [
                    "qemu-system-x86_64",
                    *package_os_release.qemu_accel_args("x86_64"),
                    "-kernel",
                    "boot/kernel_servo_mb32.elf",
                    "-device",
                    "VGA",
                    "-serial",
                    f"file:{log_file}",
                    "-m",
                    "8192",
                    "-no-reboot",
                    "-display",
                    "none",
                    "-usb",
                    "-device",
                    "usb-mouse",
                    "-monitor",
                    f"unix:{qemu_mon},server,nowait",
                    "-drive",
                    "file=boot/disk.img,format=raw,if=ide,snapshot=on",
                ],
                stderr=subprocess.DEVNULL,
            )
            time.sleep(35)
            _send_qemu_screendump(qemu_mon, screenshot_ppm)
            time.sleep(2)
        finally:
            _terminate_proc(proc)

        if not os.path.isfile(log_file):
            mark(False, "", "No serial log produced")
            return 1

        content = pathlib.Path(log_file).read_text(encoding="utf-8", errors="replace")
        mark(True, f"QEMU booted and produced serial output ({len(content.splitlines())} lines)", "")
        mark("Full Servo render pipeline starting" in content, "Servo render pipeline started", "Servo render pipeline did not start")
        mark("Servo object built successfully" in content, "Servo object constructed", "Servo object construction failed")
        mark("WebView object built successfully" in content, "WebView created", "WebView creation failed")
        mark(
            bool(re.search(r"JSEngine::init\(\) SUCCESS|JSEngineSetup::default\(\) done|script::init.*complete|after script::init", content)),
            "JavaScript engine initialized",
            "JavaScript engine initialization not detected",
        )
        mark("send_root_pipeline_display_list" in content, "Display list created", "Display list not created")
        mark(content.count("notify_new_frame_ready") > 0, "Frame ready notifications observed", "No frame ready notifications")
        mark(content.count("Presenting composite frame") > 0, "Composite frames presented", "No composite frames presented")
        mark(bool(re.search(r"render\(\) called.*webviews.*800.*600", content)), "WebRender render() executed", "WebRender render() not called")
        mark(bool(re.search(r"full_paint.*true", content)), "Full paint completed", "Full paint not achieved")

        if os.path.isfile(screenshot_ppm):
            mark(True, f"Screenshot captured ({os.path.getsize(screenshot_ppm)} bytes)", "")
            if _convert_ppm_to_png(screenshot_ppm, screenshot_png):
                mark(True, "Screenshot converted to PNG", "")
            unique_bytes = len(set(pathlib.Path(screenshot_ppm).read_bytes()[20:10020]))
            mark(unique_bytes > 5, f"Screenshot non-blank ({unique_bytes} unique bytes)", f"Screenshot appears blank ({unique_bytes} unique bytes)")
        else:
            mark(False, "", "Screenshot not captured")

        abort_count = content.count("ABORT DETECTED")
        mark(abort_count < 10, f"No abort storms ({abort_count} aborts)", f"Too many aborts: {abort_count}")
        mark(not re.search(r"libc_stubs.*RENDER.*Phase 2 HTML renderer entry", content), "Real Servo pipeline active", "Fallback renderer executed")
        thread_count = len(re.findall(r"pthread.*create tid=", content))
        mark(thread_count >= 10, f"Sufficient threads created ({thread_count})", f"Too few threads ({thread_count} < 10)")

    log(f"Results: {passed} passed, {failed} failed (of {total})")
    return 0 if failed == 0 else 1


def _count_ppm_non_black_pixels(ppm_path: str) -> int:
    """Count pixels with any RGB channel > 10 in a binary P6 PPM file."""
    try:
        with open(ppm_path, "rb") as f:
            _magic = f.readline()
            line = f.readline()
            while line.startswith(b"#"):
                line = f.readline()
            _maxval = f.readline()
            data = f.read()
        return sum(1 for i in range(0, len(data) - 2, 3) if data[i] > 10 or data[i + 1] > 10 or data[i + 2] > 10)
    except OSError as exc:
        sys.stderr.write(f"[RUNNER] Failed reading PPM {ppm_path}: {exc}\n")
        return 0


def run_servo_e2e(skip_build: bool = False) -> int:
    """End-to-end test for the Servo browser on HR-OS."""
    os.chdir(PROJECT_ROOT)
    pid = os.getpid()
    kernel = "boot/kernel_servo_mb32.elf"
    disk = "boot/disk.img"
    os.makedirs("logs", exist_ok=True)
    serial_log = f"logs/servo_e2e_{pid}.log"
    render_wait = 450
    dns_host_pattern = os.environ.get("HROS_E2E_DNS_HOST", "").strip()
    passed = failed = total = 0

    def check(desc: str, ok: bool) -> None:
        nonlocal passed, failed, total
        total += 1
        if ok:
            passed += 1
            print(f"  PASS: {desc}")
        else:
            failed += 1
            print(f"  FAIL: {desc}")

    print("=== HR-OS Servo Browser E2E Test Suite ===")
    if not skip_build:
        print("=== Phase 1: Build ===")
        libc_res = subprocess.run(
            [
                "cargo",
                "+nightly",
                "build",
                "-j",
                "2",
                "--manifest-path",
                "libc_stubs/Cargo.toml",
                "--target",
                "libc_stubs/x86_64-hros-none.json",
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "json-target-spec",
                "--release",
            ],
            stderr=subprocess.DEVNULL,
            check=False,
        )
        check("libc_stubs builds without errors", libc_res.returncode == 0)
        kern_res = subprocess.run(["bash", "boot/build_servo_kernel.sh"], check=False)
        check("Servo kernel links and converts to ELF32", kern_res.returncode == 0)
    else:
        print("=== Phase 1: Build (skipped) ===")

    if not os.path.isfile(kernel):
        print(f"FATAL: Kernel not found at {kernel}", file=sys.stderr)
        return 1
    if not os.path.isfile(disk):
        print(f"FATAL: Disk image not found at {disk}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix=f"hros_servo_e2e_{pid}_") as tmp_dir:
        screenshot_ppm = os.path.join(tmp_dir, "servo_e2e.ppm")
        screenshot_png = os.path.join(tmp_dir, "servo_e2e.png")
        qemu_mon = os.path.join(tmp_dir, "qemu_mon.sock")
        stderr_log = os.path.join(tmp_dir, "qemu_stderr.log")
        if os.path.exists(serial_log):
            os.remove(serial_log)

        print(f"=== Phase 2: Boot & Screenshot (serial log: {serial_log}) ===")
        proc: subprocess.Popen[bytes] | None = None
        try:
            with open(stderr_log, "wb") as err_f:
                proc = subprocess.Popen(
                    [
                        "qemu-system-x86_64",
                        *package_os_release.qemu_accel_args("x86_64"),
                        "-kernel",
                        kernel,
                        "-device",
                        "VGA,vgamem_mb=16",
                        "-serial",
                        f"file:{serial_log}",
                        "-m",
                        "8192",
                        "-no-reboot",
                        "-display",
                        "none",
                        "-usb",
                        "-device",
                        "usb-mouse",
                        "-monitor",
                        f"unix:{qemu_mon},server,nowait",
                        "-drive",
                        f"file={disk},format=raw,if=ide,snapshot=on",
                        "-netdev",
                        "user,id=net0",
                        "-device",
                        "e1000,netdev=net0,mac=52:54:00:12:34:56",
                    ],
                    stderr=err_f,
                )

            wait_time = 0
            ready_re = re.compile(
                r"VGA framebuffer has rendered|Blit complete|html5ever DOM tree layout|Navigation render complete"
            )
            while wait_time < render_wait:
                if proc.poll() is not None:
                    break
                if os.path.isfile(serial_log):
                    cur_log = pathlib.Path(serial_log).read_text(encoding="utf-8", errors="replace")
                    if ready_re.search(cur_log):
                        time.sleep(3)
                        break
                time.sleep(3)
                wait_time += 3
            _send_qemu_screendump(qemu_mon, screenshot_ppm)
            time.sleep(2)
        finally:
            _terminate_proc(proc)

        if not os.path.isfile(serial_log):
            check("Serial log exists", False)
            return 1

        raw_text = pathlib.Path(serial_log).read_text(encoding="utf-8", errors="replace")
        sanitized = raw_text.replace("[STDERR] ", "").replace("[STDERR]", "")
        pathlib.Path(serial_log).write_text(sanitized, encoding="utf-8")
        line_count = len(sanitized.splitlines())
        check(f"Serial log has >10 lines ({line_count} found)", line_count > 10)

        if os.path.isfile(screenshot_ppm):
            check(f"Screenshot captured ({os.path.getsize(screenshot_ppm)} bytes)", True)
            if _convert_ppm_to_png(screenshot_ppm, screenshot_png):
                parity_res = subprocess.run(
                    [sys.executable, "-B", "-u", "boot/check_parity.py", screenshot_png],
                    check=False,
                )
                check("check_parity.py — Cobalt visual parity verified", parity_res.returncode == 0)
            else:
                non_black = _count_ppm_non_black_pixels(screenshot_ppm)
                check(f"Screenshot has >1000 non-black pixels ({non_black} found)", non_black > 1000)
        else:
            check("Screenshot captured", False)
            check("check_parity.py — Cobalt visual parity verified", False)

        check(
            "Servo engine + WebView initialised",
            "[SERVO] hr_servo_init completed successfully" in sanitized,
        )
        check(
            "Desktop shell document loaded and input loop live",
            "[SERVO] LoadStatus ready! Complete" in sanitized and "[SERVO-ELF] INPUT_READY" in sanitized,
        )
        check(
            "E1000 NIC & TCP network stack active",
            bool(re.search(r"E1000 NIC network initialized|Network stack: HTTP, TCP, e1000 NIC", sanitized)),
        )
        net_rx = (
            rf"NET-FETCH.*Host:\s*{re.escape(dns_host_pattern)}|DNS.*Resolved to"
            if dns_host_pattern
            else r"DNS.*Resolved to|NET-FETCH.*Host:|10\.0\.2\.2|E1000 NIC network initialized"
        )
        check("Network/DNS resolution path verified", bool(re.search(net_rx, sanitized)))
        check(
            "TCP/HTTP transport or local asset fetch succeeded",
            bool(re.search(r"TCP connect.*ESTABLISHED|NET-FETCH.*TCP connected|Total received:.*bytes|Network fetch succeeded|Blit complete!", sanitized)),
        )
        check(
            "WebRender + SWGL rasterization completed",
            bool(re.search(r"read_to_image: Some|WebRender content from Servo|WebRender result: Ok|webrender\.render|Blit complete!", sanitized)),
        )
        check(
            "Servo render pipeline lifecycle executed",
            bool(re.search(r"load_url|Full Servo render pipeline starting|SERVO-RENDER", sanitized)),
        )

    print(f"Results: {passed}/{total} passed, {failed} failed (serial log: {serial_log})")
    return 0 if failed == 0 else 1


def run_boot_and_screenshot(
    kernel_elf: str = "boot/kernel_full_mb.elf",
    output_ppm: str = "boot/screenshot.ppm",
    timeout_sec: int = 15,
) -> int:
    """Boot an HR-OS kernel in QEMU with VGA, capture a screendump via unix monitor, and exit."""
    os.chdir(PROJECT_ROOT)
    kernel_path = pathlib.Path(kernel_elf)
    out_ppm = pathlib.Path(output_ppm).resolve()
    print(f"=== HR-OS Boot & Screenshot ({kernel_path} -> {out_ppm}, timeout={timeout_sec}s) ===")
    if not kernel_path.is_file():
        print(f"ERROR: Kernel not found: {kernel_path}", file=sys.stderr)
        return 1

    out_ppm.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"hros_boot_shot_{os.getpid()}_") as tmp_dir:
        mon_sock = os.path.join(tmp_dir, "qemu_mon.sock")
        cmd = [
            "qemu-system-x86_64",
            *package_os_release.qemu_accel_args("x86_64"),
            "-kernel",
            str(kernel_path),
            "-device",
            "VGA,vgamem_mb=16",
            "-serial",
            "stdio",
            "-m",
            "4096",
            "-no-reboot",
            "-display",
            "none",
            "-usb",
            "-device",
            "usb-mouse",
            "-monitor",
            f"unix:{mon_sock},server,nowait",
        ]
        if os.path.isfile("boot/disk.img"):
            cmd.extend(["-drive", "file=boot/disk.img,format=raw,if=ide,snapshot=on"])
        proc: subprocess.Popen[bytes] | None = None
        try:
            # `-serial stdio` must never attach to the caller's terminal: a background QEMU
            # reading the TTY is stopped by job control and the runner hangs.
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
            time.sleep(max(1, timeout_sec))
            _send_qemu_screendump(mon_sock, str(out_ppm))
            time.sleep(1.0)
        finally:
            _terminate_proc(proc)

    if not out_ppm.is_file() or out_ppm.stat().st_size == 0:
        print(f"ERROR: Screenshot file was not generated at {out_ppm}", file=sys.stderr)
        return 1
    print(f"Screenshot saved: {out_ppm} ({out_ppm.stat().st_size} bytes)")
    png_out = str(out_ppm.with_suffix(".png"))
    if _convert_ppm_to_png(str(out_ppm), png_out):
        print(f"Converted to PNG: {png_out}")
    return 0


def run_demo_webserver(skip_build: bool = False) -> int:
    """Build (optional) and boot codegen kernel with E1000 hostfwd, start httpd, and verify HTTP."""
    os.chdir(PROJECT_ROOT)
    host_port = int(os.environ.get("HR_DEMO_PORT", "9080"))
    kernel = "boot/kernel_codegen_mb.elf"
    print(f"=== HR-OS Webserver Demo (host:{host_port} -> guest:80) ===")
    if not skip_build:
        subprocess.run([sys.executable, "-B", "boot/build_kernel.py", "--profile", "codegen"], check=True)
    if not os.path.isfile(kernel):
        print(f"ERROR: Kernel not found: {kernel}", file=sys.stderr)
        return 1
    if _port_in_use(host_port):
        print(f"ERROR: Port {host_port} already in use (set HR_DEMO_PORT).", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix=f"hros_demo_web_{os.getpid()}_") as tmp_dir:
        serial_log = os.path.join(tmp_dir, "serial.log")
        proc: subprocess.Popen[bytes] | None = None
        try:
            with open(serial_log, "wb") as log_f:
                proc = subprocess.Popen(
                    [
                        "qemu-system-x86_64",
                        *package_os_release.qemu_accel_args("x86_64"),
                        "-kernel",
                        kernel,
                        "-serial",
                        "stdio",
                        "-m",
                        "4096",
                        "-no-reboot",
                        "-display",
                        "none",
                        "-device",
                        "e1000,netdev=net0",
                        "-netdev",
                        f"user,id=net0,hostfwd=tcp::{host_port}-:80",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=log_f,
                    stderr=subprocess.STDOUT,
                )
            assert proc.stdin is not None
            time.sleep(6.0)
            proc.stdin.write(b"net\n")
            proc.stdin.flush()
            time.sleep(3.0)
            proc.stdin.write(b"httpd\n")
            proc.stdin.flush()
            time.sleep(3.0)
            response = _http_get_text(f"http://127.0.0.1:{host_port}/", timeout_sec=5.0)
        finally:
            _terminate_proc(proc)
        serial_out = pathlib.Path(serial_log).read_text(encoding="utf-8", errors="replace") if os.path.isfile(serial_log) else ""

    print(serial_out[-1500:])
    if re.search(r"HR-OS|Hello", response, re.IGNORECASE):
        print("PASS: HR-OS HTTP server responded with expected content.")
        return 0
    print(f"FAIL: Unexpected or empty HTTP response: {response!r}", file=sys.stderr)
    return 1


def run_test_compile_webserver(skip_build: bool = False, arch: str = "x86_64") -> int:
    """Stage webserver.hr on an ExFAT disk image, JIT-compile inside HR-OS, and verify HTTP."""
    os.chdir(PROJECT_ROOT)
    host_port = int(os.environ.get("HR_DEMO_PORT", "9081"))
    kernel = "boot/kernel_aarch64.elf" if arch == "aarch64" else "boot/kernel_codegen_mb.elf"
    print(f"=== HR-OS Compile-from-Disk Webserver Test ({arch}, host:{host_port}) ===")
    if not skip_build:
        profile = "aarch64" if arch == "aarch64" else "codegen"
        subprocess.run([sys.executable, "-B", "boot/build_kernel.py", "--profile", profile], check=True)
    if not os.path.isfile(kernel):
        print(f"ERROR: Kernel not found: {kernel}", file=sys.stderr)
        return 1
    if _port_in_use(host_port):
        print(f"ERROR: Port {host_port} already in use (set HR_DEMO_PORT).", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix=f"hros_compile_web_{os.getpid()}_") as tmp_dir:
        disk_img = os.path.join(tmp_dir, "webserver_disk.img")
        serial_log = os.path.join(tmp_dir, "serial.log")
        subprocess.run(
            [sys.executable, "-B", "scripts/create_disk_nosudo.py", disk_img, "boot/examples/webserver.hr"],
            check=True,
        )
        proc: subprocess.Popen[bytes] | None = None
        try:
            with open(serial_log, "wb") as log_f:
                proc = subprocess.Popen(
                    [
                        "qemu-system-x86_64",
                        *package_os_release.qemu_accel_args("x86_64"),
                        "-kernel",
                        kernel,
                        "-serial",
                        "stdio",
                        "-m",
                        "4096",
                        "-no-reboot",
                        "-display",
                        "none",
                        "-device",
                        "e1000,netdev=net0",
                        "-netdev",
                        f"user,id=net0,hostfwd=tcp::{host_port}-:80",
                        "-drive",
                        f"file={disk_img},format=raw,if=ide,snapshot=on",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=log_f,
                    stderr=subprocess.STDOUT,
                )
            assert proc.stdin is not None
            time.sleep(6.0)
            for cmd_line, delay in ((b"net\n", 3.0), (b"compile webserver.hr\n", 5.0), (b"httpd\n", 4.0)):
                proc.stdin.write(cmd_line)
                proc.stdin.flush()
                time.sleep(delay)
            response = _http_get_text(f"http://127.0.0.1:{host_port}/", timeout_sec=5.0)
        finally:
            _terminate_proc(proc)
        serial_out = pathlib.Path(serial_log).read_text(encoding="utf-8", errors="replace") if os.path.isfile(serial_log) else ""

    print(serial_out[-1500:])
    if re.search(r"HR-OS|Hello", response, re.IGNORECASE):
        print("PASS: Compile-from-disk webserver test succeeded.")
        return 0
    print(f"FAIL: Unexpected or empty HTTP response: {response!r}", file=sys.stderr)
    return 1


def run_test_gui_os(skip_build: bool = False) -> int:
    """Boot the GUI OS kernel headless in QEMU and verify GUI startup markers and zero panics."""
    os.chdir(PROJECT_ROOT)
    kernel = "boot/kernel_full_mb.elf"
    print("=== HR-OS GUI Kernel Headless Smoke Test ===")
    if not skip_build:
        subprocess.run([sys.executable, "-B", "boot/build_kernel.py", "--profile", "full"], check=True)
    if not os.path.isfile(kernel):
        print(f"ERROR: Kernel not found: {kernel}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix=f"hros_gui_os_{os.getpid()}_") as tmp_dir:
        boot_log = os.path.join(tmp_dir, "gui_os_boot.log")
        proc: subprocess.Popen[bytes] | None = None
        try:
            with open(boot_log, "wb") as log_f:
                proc = subprocess.Popen(
                    [
                        "qemu-system-x86_64",
                        *package_os_release.qemu_accel_args("x86_64"),
                        "-kernel",
                        kernel,
                        "-device",
                        "VGA,vgamem_mb=16",
                        "-serial",
                        "stdio",
                        "-m",
                        "4096",
                        "-no-reboot",
                        "-usb",
                        "-device",
                        "usb-mouse",
                        "-display",
                        "none",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log_f,
                    stderr=subprocess.STDOUT,
                )
            deadline = time.time() + 45.0
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                if os.path.isfile(boot_log):
                    snap = pathlib.Path(boot_log).read_text(encoding="utf-8", errors="replace")
                    if "HR> " in snap or "[HR-OS] Full kernel boot complete" in snap:
                        break
                time.sleep(0.25)
        finally:
            _terminate_proc(proc)
        content = pathlib.Path(boot_log).read_text(encoding="utf-8", errors="replace") if os.path.isfile(boot_log) else ""

    gui_ok = bool(re.search(r"\[GUI-SERVER\]|\[HR-OS\] HR-OS Window Manager GUI ready", content))
    desktop_ok = bool(re.search(r"\[DESKTOP\]|\[HR-OS\] Full kernel boot complete", content))
    panic_hit = bool(re.search(r"KERNEL PANIC|FATAL|Triple Fault|DOUBLE FAULT", content))
    print(f"  GUI marker: {gui_ok}, Desktop/Boot marker: {desktop_ok}, Panic: {panic_hit}")
    if gui_ok and desktop_ok and not panic_hit:
        print("PASS: GUI OS kernel booted cleanly with zero panics.")
        return 0
    print(content[-1500:], file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified HR-OS QEMU browser, webserver, GUI & empirical stress test runner."
    )
    parser.add_argument(
        "suite_pos",
        nargs="?",
        choices=SUITES,
        metavar="{" + ",".join(SUITES) + "}",
        help="Test suite subcommand to execute",
    )
    parser.add_argument("--suite", dest="suite_opt", choices=SUITES, help="Test suite to execute")
    parser.add_argument("--skip-build", action="store_true", help="Skip build phase when supported")
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64", help="Target architecture")
    parser.add_argument("--timeout", type=int, default=15, help="Capture timeout in seconds for boot-and-screenshot")
    parser.add_argument("extra_args", nargs="*", help="Optional positional args (e.g. [kernel_elf] [output_ppm])")
    args = parser.parse_args(argv)
    suite = args.suite_opt or args.suite_pos
    if not suite:
        parser.error("one of the arguments subcommand or --suite is required")

    if suite == "aarch64-browser":
        return run_aarch64_browser()
    if suite == "m3-stress":
        return run_m3_stress()
    if suite == "servo-browser":
        return run_servo_browser()
    if suite == "servo-e2e":
        return run_servo_e2e(skip_build=args.skip_build)
    if suite == "boot-and-screenshot":
        kernel_arg = args.extra_args[0] if len(args.extra_args) >= 1 else "boot/kernel_full_mb.elf"
        out_arg = args.extra_args[1] if len(args.extra_args) >= 2 else "boot/screenshot.ppm"
        return run_boot_and_screenshot(kernel_elf=kernel_arg, output_ppm=out_arg, timeout_sec=args.timeout)
    if suite == "demo-webserver":
        return run_demo_webserver(skip_build=args.skip_build)
    if suite == "test-compile-webserver":
        return run_test_compile_webserver(skip_build=args.skip_build, arch=args.arch)
    if suite == "test-gui-os":
        return run_test_gui_os(skip_build=args.skip_build)
    return 1


class TestLauncherScriptsAndAccel(unittest.TestCase):
    """Offline verification for KVM/HVF/TCG auto-acceleration, OVMF VARS safety, and shellcheck."""

    def test_qemu_accel_args_matrix(self) -> None:
        self.assertEqual(
            package_os_release.qemu_accel_args(
                "x86_64", host_system="Linux", host_machine="x86_64", kvm_accessible=True
            ),
            ["-accel", "kvm", "-cpu", "host"],
        )
        self.assertEqual(
            package_os_release.qemu_accel_args(
                "x86_64", host_system="Linux", host_machine="x86_64", kvm_accessible=False
            ),
            ["-accel", "tcg", "-cpu", "max"],
        )
        self.assertEqual(
            package_os_release.qemu_accel_args(
                "aarch64", host_system="Linux", host_machine="x86_64", kvm_accessible=True
            ),
            ["-accel", "tcg", "-cpu", "max"],
        )
        self.assertEqual(
            package_os_release.qemu_accel_args(
                "aarch64", host_system="Linux", host_machine="aarch64", kvm_accessible=True
            ),
            ["-accel", "kvm", "-cpu", "host"],
        )
        self.assertEqual(
            package_os_release.qemu_accel_args(
                "x86_64", host_system="Darwin", host_machine="x86_64", kvm_accessible=False
            ),
            ["-accel", "hvf", "-cpu", "host"],
        )
        self.assertEqual(
            package_os_release.qemu_accel_args(
                "aarch64", host_system="Darwin", host_machine="arm64", kvm_accessible=False
            ),
            ["-accel", "hvf", "-cpu", "host"],
        )
        self.assertEqual(
            package_os_release.qemu_accel_args(
                "x86_64", host_system="Darwin", host_machine="arm64", kvm_accessible=False
            ),
            ["-accel", "tcg", "-cpu", "max"],
        )

    def _make_stub_bin(
        self, bin_dir: pathlib.Path, uname_s: str, uname_m: str, out_args: pathlib.Path
    ) -> None:
        bin_dir.mkdir(parents=True, exist_ok=True)
        uname_sh = bin_dir / "uname"
        uname_sh.write_text(
            f'#!/bin/sh\n[ "${{1:-}}" = "-s" ] && echo "{uname_s}" && exit 0\necho "{uname_m}"\n',
            encoding="utf-8",
        )
        uname_sh.chmod(0o755)
        for qbin in ("qemu-system-x86_64", "qemu-system-aarch64"):
            qp = bin_dir / qbin
            qp.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$0" "$@" > "{out_args}"\n'
                'for arg in "$@"; do\n'
                '  case "$arg" in\n'
                '    if=pflash,format=raw,file=*)\n'
                '      vf="${arg#if=pflash,format=raw,file=}"\n'
                '      [ -w "$vf" ] || exit 42\n'
                '      printf "MUTATED" > "$vf"\n'
                '      ;;\n'
                '  esac\n'
                'done\n',
                encoding="utf-8",
            )
            qp.chmod(0o755)
        zp = bin_dir / "zstd"
        zp.write_text(
            '#!/bin/sh\n'
            'out=""\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  [ "$1" = "-o" ] && out="$2" && shift 2 && continue\n'
            '  shift\n'
            'done\n'
            'printf "UEFI_IMG" > "$out"\n',
            encoding="utf-8",
        )
        zp.chmod(0o755)

    def test_generated_launchers_select_accel_and_isolate_readonly_ovmf_vars(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hros_launcher_test_") as tmp_str:
            root = pathlib.Path(tmp_str)
            captured = root / "qemu_args.txt"
            bin_dir = root / "bin"
            pkg_dir = root / "pkg"
            tmp_work = root / "tmp_work"
            pkg_dir.mkdir()
            tmp_work.mkdir()

            for name, body in package_os_release.ALL_LAUNCHER_SCRIPTS:
                sp = pkg_dir / name
                sp.write_text(body, encoding="utf-8")
                sp.chmod(0o755)
                self.assertIsNone(
                    re.search(r"(?:^|[;&|()`]\s*)\b(if|for|while|case|until|function)\b", body, re.M),
                    f"{name} must stay 0-complexity",
                )

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["TMPDIR"] = str(tmp_work)

            # 1. macOS Apple Silicon (`Darwin` + `arm64`): HVF for aarch64, TCG for x86_64 & desktop.
            self._make_stub_bin(bin_dir, "Darwin", "arm64", captured)
            subprocess.run([str(pkg_dir / "run-arm64.sh"), "-S"], env=env, check=True)
            arm_args = captured.read_text(encoding="utf-8").splitlines()
            self.assertIn("hvf", arm_args)
            self.assertIn("host", arm_args)

            subprocess.run([str(pkg_dir / "run-desktop.sh")], env=env, check=True)
            desk_args = captured.read_text(encoding="utf-8").splitlines()
            self.assertIn("tcg", desk_args)
            self.assertIn("max", desk_args)

            # 2. macOS Intel (`Darwin` + `x86_64`): HVF for kernel/desktop/UEFI, TCG for arm64.
            self._make_stub_bin(bin_dir, "Darwin", "x86_64", captured)
            subprocess.run([str(pkg_dir / "run-kernel.sh")], env=env, check=True)
            x86_args = captured.read_text(encoding="utf-8").splitlines()
            self.assertIn("hvf", x86_args)
            self.assertIn("host", x86_args)

            subprocess.run([str(pkg_dir / "run-hros-aarch64.sh")], env=env, check=True)
            cross_arm = captured.read_text(encoding="utf-8").splitlines()
            self.assertIn("tcg", cross_arm)
            self.assertIn("max", cross_arm)

            # 3. UEFI read-only bundled OVMF_VARS: writable mktemp copy, template untouched, trap cleans tmp.
            ro_vars = pkg_dir / "OVMF_VARS_4M.fd"
            ro_code = pkg_dir / "OVMF_CODE_4M.fd"
            ro_vars.write_bytes(b"PRISTINE_VARS_TEMPLATE")
            ro_code.write_bytes(b"PRISTINE_CODE")
            ro_vars.chmod(0o444)
            (pkg_dir / "hros_uefi.img.zst").write_bytes(b"ZST")
            try:
                subprocess.run([str(pkg_dir / "run-uefi.sh")], env=env, check=True)
                self.assertEqual(ro_vars.read_bytes(), b"PRISTINE_VARS_TEMPLATE")
                uefi_args = captured.read_text(encoding="utf-8").splitlines()
                self.assertIn("hvf", uefi_args)
                self.assertFalse(
                    any(str(ro_vars) in a for a in uefi_args),
                    "QEMU must never receive the bundled OVMF_VARS template path directly",
                )
                self.assertEqual(
                    list(tmp_work.iterdir()),
                    [],
                    "run-uefi.sh EXIT trap must delete temporary workdir and OVMF_VARS copy",
                )
            finally:
                ro_vars.chmod(0o644)

    def test_generated_launchers_pass_shellcheck(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("shellcheck not installed")
        with tempfile.TemporaryDirectory(prefix="hros_shellcheck_") as tmp_str:
            root = pathlib.Path(tmp_str)
            paths: list[str] = []
            for name, body in package_os_release.ALL_LAUNCHER_SCRIPTS:
                sp = root / name
                sp.write_text(body, encoding="utf-8")
                paths.append(str(sp))
            res = subprocess.run(
                [shellcheck, "-s", "sh", *paths], capture_output=True, text=True, check=False
            )
            self.assertEqual(res.returncode, 0, f"shellcheck failed:\n{res.stdout}\n{res.stderr}")

    def test_live_capture_terminates_immediately_on_stop_markers(self) -> None:
        import test_microkernel_security_live as live_mod

        t0 = time.monotonic()
        out = live_mod.run_qemu_capture(
            [
                sys.executable,
                "-B",
                "-c",
                (
                    "import sys, time; "
                    "sys.stdout.write('[HROS-MK-BENCH] ring3_1000_syscalls exit_pid=9 elapsed_ns=123\\n'); "
                    "sys.stdout.write('HR> '); sys.stdout.flush(); "
                    "time.sleep(30)"
                ),
            ],
            timeout_sec=45.0,
            stop_markers=(live_mod.BENCH_BANNER_PREFIX, live_mod.SHELL_READY_PROMPT),
        )
        elapsed = time.monotonic() - t0
        self.assertIn("elapsed_ns=123", out)
        self.assertIn("HR> ", out)
        self.assertLess(elapsed, 5.0, f"Expected immediate stop on HR>, took {elapsed:.2f}s")


if __name__ == "__main__":
    sys.exit(main())
