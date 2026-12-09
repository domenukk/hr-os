#!/usr/bin/env python3
"""
Live QEMU Multi-App Desktop Verification Suite for HR-OS
========================================================
Boots HR-OS kernel32.elf in QEMU, verifies the initial desktop + CosmoBrowse
(Servo Web Browser) boot window, and systematically switches across all 19
native desktop applications using QEMU monitor hotkeys (`alt-f1`..`alt-f12`,
`alt-insert`/`alt-ins`, `alt-home`, `alt-pgup`, `alt-delete`/`alt-del`,
`alt-end`, `alt-pgdn`, and `alt-scroll_lock`), capturing PNG screenshots and
verifying distinct visual digests and zero kernel faults for every app window.
"""

import os
import signal
import sys
sys.dont_write_bytecode = True
import socket
import subprocess
import time

BOOT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BOOT_DIR)
KERNEL_ELF = os.path.join(BOOT_DIR, "kernel32.elf")
DISK_IMG = os.path.join(BOOT_DIR, "disk.img")
ARTIFACT_DIR = os.environ.get("HROS_ARTIFACT_DIR", "/tmp/hros_live_artifacts")

for _p in (PROJECT_ROOT, BOOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from ui_test_framework.server import UITestbedServer

APPS = [
    ("screenshot_app_01_desktop_browser.png",    "alt-f2",          "App 1: Servo Web Browser"),
    ("screenshot_app_02_file_explorer.png",      "alt-f1",          "App 0: ExFAT File Explorer"),
    ("screenshot_app_03_hrcode_editor.png",      "alt-f3",          "App 2: HR-Code Text Editor"),
    ("screenshot_app_04_calculator.png",         "alt-f4",          "App 3: Calculator"),
    ("screenshot_app_05_task_manager.png",       "alt-f5",          "App 4: Task Manager"),
    ("screenshot_app_06_diagnostics.png",        "alt-f6",          "App 7: System Diagnostics"),
    ("screenshot_app_07_terminal_shell.png",     "alt-f7",          "App 5: Native Terminal Shell"),
    ("screenshot_app_08_wasm_jit_runner.png",    "alt-f8",          "App 6: WASM Cranelift JIT Runner"),
    ("screenshot_app_09_weather.png",            "alt-f9",          "App 8: Weather Station"),
    ("screenshot_app_10_minesweeper.png",        "alt-f10",         "App 9: Minesweeper Game"),
    ("screenshot_app_11_paint.png",              "alt-f11",         "App 10: PixelPaint"),
    ("screenshot_app_12_network_status.png",     "alt-f12",         "App 11: Network Status Dialog"),
    ("screenshot_app_13_display_properties.png", "alt-insert",      "App 12: Display Properties"),
    ("screenshot_app_14_help_support.png",       "alt-delete",      "App 13: Help and Support Center"),
    ("screenshot_app_15_remote_desktop.png",     "alt-scroll_lock", "App 14: Remote Desktop Connection"),
    ("screenshot_app_16_run_dialog.png",         "alt-home",        "App 15: Classic Run Dialog"),
    ("screenshot_app_17_turn_off_computer.png",  "alt-end",         "App 16: Turn Off Computer Modal"),
    ("screenshot_app_18_datetime_properties.png","alt-pgup",        "App 17: Date and Time Properties"),
    ("screenshot_app_19_volume_control.png",     "alt-pgdn",        "App 18: Master Volume Control"),
]


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def send_mon(mon, cmd):
    try:
        mon.sendall((cmd + "\n").encode("utf-8"))
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"  [MON ERROR] sendall({cmd}) failed: {exc}\n")
        return
    time.sleep(0.1)
    resp = b""
    try:
        mon.setblocking(False)
        while True:
            try:
                chunk = mon.recv(4096)
            except BlockingIOError:
                break
            if not chunk:
                break
            resp += chunk
    except OSError as exc:
        sys.stderr.write(f"  [MON DRAIN] {exc}\n")
    finally:
        mon.setblocking(True)
        mon.settimeout(2.0)
    if resp and (b"unknown" in resp.lower() or b"error" in resp.lower()):
        print(f"  [MON WARN] {cmd} -> {resp.decode('utf-8', errors='ignore').strip()}")


def send_mouse_click(mon, x, y):
    send_mon(mon, "mouse_move -1000 1000")
    time.sleep(0.05)
    send_mon(mon, f"mouse_move {x} {-y}")
    time.sleep(0.05)
    send_mon(mon, "mouse_button 1")
    time.sleep(0.05)
    send_mon(mon, "mouse_button 0")


def wait_for_screendump(ppm_path, mon, max_wait=8.0):
    start = time.time()
    while time.time() - start < max_wait:
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) >= 1400000:
            return True
        time.sleep(0.2)
    # Re-issue screendump if not yet written
    print(f"  [RETRY] Re-issuing screendump for {ppm_path}...")
    send_mon(mon, f"screendump {ppm_path}")
    start = time.time()
    while time.time() - start < 5.0:
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) >= 1400000:
            return True
        time.sleep(0.2)
    return os.path.exists(ppm_path) and os.path.getsize(ppm_path) >= 1400000


def ppm_to_png_and_hash(ppm_path, png_path):
    subprocess.run(["convert", ppm_path, png_path], check=True)
    with open(ppm_path, "rb") as f:
        data = f.read()
    import hashlib
    return hashlib.sha256(data).hexdigest()


def is_ready_for_capture():
    if not os.path.exists("/tmp/qemu_all_apps_serial.log"):
        return False
    try:
        with open("/tmp/qemu_all_apps_serial.log", "rb") as f:
            data = f.read()
        return (
            b"[SERVO-ELF] PRESENT_FRAME" in data
            and data.count(b"[SERVO] LoadStatus ready! Complete") >= 2
        )
    except OSError as exc:
        sys.stderr.write(f"  [SERIAL READ] is_ready_for_capture: {exc}\n")
        return False


def count_present_frames():
    if not os.path.exists("/tmp/qemu_all_apps_serial.log"):
        return 0
    try:
        with open("/tmp/qemu_all_apps_serial.log", "rb") as f:
            data = f.read()
        return data.count(b"[SERVO-ELF] PRESENT_FRAME")
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"  [SERIAL READ] count_present_frames: {exc}\n")
        return 0


def main():
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    mon_port = get_free_port()
    qemu_cmd = [
        "qemu-system-x86_64",
        "-machine", "accel=kvm:tcg",
        "-kernel", KERNEL_ELF,
        "-device", "VGA,vgamem_mb=16",
        "-drive", f"file={DISK_IMG},format=raw,if=ide,snapshot=on",
        "-m", "8192",
        "-cpu", "Haswell",
        "-no-reboot",
        "-serial", "file:/tmp/qemu_all_apps_serial.log",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-display", "none",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        "-netdev", "user,id=net0",
    ]
    if os.path.exists("/tmp/qemu_all_apps_serial.log"):
        os.remove("/tmp/qemu_all_apps_serial.log")

    print(f"[TEST] Starting QEMU on monitor port {mon_port}...")
    http_server = UITestbedServer(port=18080)
    server_started = http_server.start()
    if server_started:
        print("[TEST] Started embedded HTTP testbed server on port 18080 (guest 10.0.2.2:18080)")
    else:
        print("[TEST] Warning: Could not start HTTP server on 18080 (port may already be bound)")

    proc = subprocess.Popen(
        qemu_cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    mon = None
    try:
        time.sleep(1.5)
        mon = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        mon.settimeout(2.0)
        mon.connect(("127.0.0.1", mon_port))
        try:
            mon.recv(4096)
        except OSError as exc:
            sys.stderr.write(f"[TEST] initial monitor banner drain note: {exc}\n")

        print("[TEST] Waiting for initial desktop + Servo browser boot & first frame presentation...")
        for second in range(300):
            if is_ready_for_capture():
                p = count_present_frames()
                print(f"[TEST] Initial Servo Browser frame presented after {second}s! (PRESENT_FRAME={p})")
                break
            if second % 10 == 0:
                print(f"  [WAIT] {second}s elapsed, waiting for Servo ready...")
            time.sleep(1.0)

        # Wait until initial desktop icon-decode repaints quiesce (no new PRESENT_FRAME for 8s)
        print("[TEST] Waiting for initial desktop icon-decode repaints to quiesce...")
        quiesce_last = count_present_frames()
        quiesce_idle = 0
        for _ in range(220):
            time.sleep(1.0)
            cur_f = count_present_frames()
            if cur_f == quiesce_last:
                quiesce_idle += 1
                if (cur_f >= 35 and quiesce_idle >= 10) or quiesce_idle >= 25:
                    break
            else:
                quiesce_last = cur_f
                quiesce_idle = 0
        print(f"[TEST] Desktop quiesced at PRESENT_FRAME={count_present_frames()}!")

        def wait_frames_settled(prev_f, min_stable=6, max_wait=45.0):
            waited_s = 0.0
            last_seen_f = prev_f
            stable = 0
            while waited_s < max_wait:
                time.sleep(1.0)
                waited_s += 1.0
                cur_f = count_present_frames()
                if cur_f > prev_f:
                    if cur_f == last_seen_f:
                        stable += 1
                        if stable >= min_stable:
                            break
                    else:
                        last_seen_f = cur_f
                        stable = 0
                else:
                    last_seen_f = cur_f
            return waited_s

        hashes = {}
        for idx, (png_name, hotkey, label) in enumerate(APPS):
            if idx > 0:
                prev_frames = count_present_frames()
                print(f"[TEST] Switching to {label} via sendkey {hotkey} (prev PRESENT_FRAME={prev_frames})...")
                send_mon(mon, f"sendkey {hotkey}")
                waited = wait_frames_settled(prev_frames, min_stable=6, max_wait=45.0)
                print(f"  Settled after {waited:.0f}s (PRESENT_FRAME={count_present_frames()})")
            else:
                print(f"[TEST] Capturing initial {label} (PRESENT_FRAME={count_present_frames()})...")

            ppm_path = f"/tmp/app_capture_{idx}.ppm"
            png_path = os.path.join(ARTIFACT_DIR, png_name)
            if os.path.exists(ppm_path):
                os.remove(ppm_path)
            send_mon(mon, f"screendump {ppm_path}")
            if not wait_for_screendump(ppm_path, mon):
                print(f"  [ERROR] Failed to obtain screendump {ppm_path}! proc.poll()={proc.poll()}")

            digest = ppm_to_png_and_hash(ppm_path, png_path)
            if os.path.exists(ppm_path):
                os.remove(ppm_path)
            hashes[label] = digest
            print(f"  ✓ Saved {png_name} (ppm_sha256={digest[:12]}...)")

            if idx < len(APPS) - 1:
                close_key = "esc" if hotkey == "alt-end" else ("ctrl-f4" if hotkey == "alt-f2" else "ctrl-w")
                prev_close_f = count_present_frames()
                send_mon(mon, f"sendkey {close_key}")
                wait_frames_settled(prev_close_f, min_stable=3, max_wait=30.0)

        print("\n=== Visual Verification Digest Summary ===")
        for label, h in hashes.items():
            print(f"  {label:<38} : {h[:16]}")

        unique_hashes = len(set(hashes.values()))
        print(f"\nUnique screenshots: {unique_hashes} / {len(APPS)}")
        assert unique_hashes == len(APPS), (
            f"Expected {len(APPS)} distinct screenshots, got {unique_hashes}"
        )
        serial_txt = open("/tmp/qemu_all_apps_serial.log", "r", encoding="utf-8", errors="replace").read()
        for crash_sig in ("KERNEL PANIC", "Triple Fault", "Double Fault", "!!! #PF Page Fault at", "mozalloc_abort"):
            assert crash_sig not in serial_txt, f"Unexpected crash signature in serial log: {crash_sig}"
        print("Kernel Stability Audit: PASS (0 crash signatures)")
        print("ALL 19 NATIVE DESKTOP APPS VERIFIED LIVE IN QEMU!")

    finally:
        if mon is not None:
            try:
                mon.close()
            except OSError as exc:
                sys.stderr.write(f"[TEST] monitor close note: {exc}\n")
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError:
            pgid = -1
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            if pgid > 0:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except OSError as exc:
                    sys.stderr.write(f"[TEST] killpg note: {exc}\n")
            proc.kill()
            proc.wait(timeout=2.0)
        if server_started and http_server:
            http_server.stop()


if __name__ == "__main__":
    main()
