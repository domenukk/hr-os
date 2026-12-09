#!/usr/bin/env python3
import os
import sys
sys.dont_write_bytecode = True
import time
import subprocess
import socket
import re
from PIL import Image
import numpy as np

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_PORT = 8888

SCENARIOS = [
    {
        "id": "web_platform_features",
        "name": "Cookies, WebStorage, Canvas 2D & Modern Features",
        "url": f"http://10.0.2.2:{TEST_PORT}/cookie_and_storage_test",
        "timeout": 20,
        "expect_keywords": [
            "GET /cookie_and_storage_test",
            "Blit complete",
            "Servo",
        ],
        "expected_colors": [
            ((13, 17, 23), "dark_bg_0d1117", 5000),
        ],
        "color_tol": 16,
        "min_variance": 50.0,
    },
    {
        "id": "post_login_dashboard",
        "name": "Authenticated Post-Redirect-Get Dashboard",
        "url": f"http://10.0.2.2:{TEST_PORT}/dashboard",
        "timeout": 20,
        "expect_keywords": [
            "session_token",
            "user_theme",
            "Blit complete",
            "Servo",
        ],
        "expected_colors": [
            ((15, 23, 42), "body_bg_slate_0f172a", 50000),
            ((34, 197, 94), "badge_border_green_22c55e", 500),
            ((74, 222, 128), "header_green_4ade80", 200),
            ((148, 163, 184), "text_slate_94a3b8", 200),
        ],
        "min_variance": 40.0,
    },
    {
        "id": "basic_auth",
        "name": "HTTP Basic Auth Authentication",
        "url": f"http://10.0.2.2:{TEST_PORT}/basic_auth_test",
        "timeout": 20,
        "expect_keywords": [
            "Blit complete",
            "Servo",
        ],
        "expected_colors": [
            ((255, 255, 255), "white_response_canvas", 50000),
        ],
        "min_variance": 5.0,
    },
    {
        "id": "chunked_encoding",
        "name": "HTTP Chunked Transfer Stream",
        "url": f"http://10.0.2.2:{TEST_PORT}/chunked_test",
        "timeout": 20,
        "expect_keywords": [
            "Blit complete",
            "Servo",
        ],
        "expected_colors": [
            ((255, 255, 255), "white_canvas", 50000),
            ((0, 0, 0), "black_text", 100),
        ],
        "min_variance": 30.0,
    },
    {
        "id": "example_https_realworld",
        "name": "Real-World HTTPS Production Target (Example.org)",
        "url": "https://example.org/",
        "timeout": 30,
        "expect_keywords": [
            "Blit complete",
            "Servo",
        ],
        "expected_colors": [
            ((238, 238, 238), "example_org_light_bg_eeeeee", 50000),
        ],
        "min_variance": 5.0,
    },
]

def build_binaries():
    print("🔨 Building servo_user.elf, kernel, and disk image...")
    for step_cmd in (
        ["bash", "boot/build_servo_user.sh", "--skip-libc-stubs"],
        ["bash", "boot/create_servo_disk.sh", "boot/disk.img"],
        ["bash", "boot/build_servo_kernel.sh", "--skip-hr-compile"],
    ):
        res = subprocess.run(step_cmd, cwd=PROJECT_ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"❌ Build failed:\n{res.stdout}\n{res.stderr}")
            return False
    print("✓ Build successful.")
    return True

def run_all_scenarios():
    entry_path = os.path.join(PROJECT_ROOT, "boot", "servo_entry.rs")
    with open(entry_path, "r", encoding="utf-8") as f:
        orig_entry = f.read()

    server_log_path = f"/tmp/qemu_cookies_srv_{os.getpid()}.log"
    server_log_f = None
    server_proc = None
    proc = None
    try:
        standalone_entry = re.sub(
            r'const DEFAULT_URL: &str = "[^"]*";',
            f'const DEFAULT_URL: &str = "http://10.0.2.2:{TEST_PORT}/login";',
            orig_entry,
        )
        with open(entry_path, "w", encoding="utf-8") as f:
            f.write(standalone_entry)

        if not build_binaries():
            return False, {}

        print("\n🚀 Starting Local Test Server...")
        server_log_f = open(server_log_path, "w+", encoding="utf-8")
        server_proc = subprocess.Popen(
            [sys.executable, "-B", "-u", "boot/test_web_server.py"],
            cwd=PROJECT_ROOT,
            stdout=server_log_f,
            stderr=subprocess.STDOUT,
        )
        time.sleep(1.0)

        sock_path = f"/tmp/qemu_cookies_{os.getpid()}.sock"
        log_path = f"/tmp/qemu_cookies_{os.getpid()}.log"

        for p in [sock_path, log_path]:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError as exc:
                    sys.stderr.write(f"[TEST] cleanup note ({p}): {exc}\n")

        qemu_cmd = [
            "qemu-system-x86_64",
            "-machine", "accel=kvm:tcg",  # try KVM, fall back to TCG
            "-kernel", "boot/kernel_servo_mb32.elf",
            "-device", "VGA,vgamem_mb=16",
            "-serial", f"file:{log_path}",
            "-m", "8192",
            "-cpu", "Haswell",
            "-no-reboot",
            "-display", "none",
            "-usb", "-device", "usb-mouse",
            "-monitor", f"unix:{sock_path},server,nowait",
            "-drive", "file=boot/disk.img,format=raw,if=ide,snapshot=on",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56"
        ]

        proc = subprocess.Popen(qemu_cmd, cwd=PROJECT_ROOT, stdin=subprocess.DEVNULL)
        print(f"⏳ Booting persistent QEMU session (PID {proc.pid})...")

        results = {}
        all_passed = True

        # Wait for initial boot and landing page render
        start_t = time.time()
        while time.time() - start_t < 45:
            if proc.poll() is not None:
                break
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    if "[SERVO] Blit complete!" in f.read():
                        time.sleep(3.0)
                        break
            time.sleep(0.5)

        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)

        def send_cmd(cmd):
            s.sendall((cmd + "\n").encode())
            time.sleep(0.04)

        key_map = {
            ":": "shift-semicolon", "/": "slash", ".": "dot", "-": "minus",
            "%": "shift-5", "_": "shift-minus", "?": "shift-slash", "=": "equal", "@": "shift-2",
            "0": "0", "1": "1", "2": "2", "3": "3", "4": "4",
            "5": "5", "6": "6", "7": "7", "8": "8", "9": "9"
        }

        for sc in SCENARIOS:
            target_id = sc["id"]
            url = sc["url"]
            print(f"\n=======================================================")
            print(f"▶ Testing Scenario: {sc['name']}")
            print(f"  URL: {url}")
            print(f"=======================================================")

            send_cmd("sendkey f6")
            time.sleep(0.15)
            for ch in url:
                if ch in key_map:
                    send_cmd(f"sendkey {key_map[ch]}")
                elif ch.isupper():
                    send_cmd(f"sendkey shift-{ch.lower()}")
                else:
                    send_cmd(f"sendkey {ch.lower()}")
            time.sleep(0.15)

            with open(log_path, "r", errors="ignore") as f:
                prev_blits = f.read().count("[SERVO] Blit complete!")

            send_cmd("sendkey ret")
            time.sleep(3.0)

            # Wait for navigation render
            st = time.time()
            while time.time() - st < sc["timeout"]:
                if os.path.exists(log_path):
                    with open(log_path, "r", errors="ignore") as f:
                        if f.read().count("[SERVO] Blit complete!") > prev_blits:
                            time.sleep(2.5)
                            break
                time.sleep(0.5)

            ppm_path = f"/tmp/screenshot_{target_id}.ppm"
            png_path = f"/tmp/screenshot_{target_id}.png"
            send_cmd(f"screendump {ppm_path}")
            time.sleep(1.0)

            if not os.path.exists(ppm_path) or os.path.getsize(ppm_path) == 0:
                print(f"❌ {sc['name']}: FAIL (Screendump missing)")
                results[target_id] = (False, "Screendump missing")
                all_passed = False
                continue

            img = Image.open(ppm_path)
            img.save(png_path)
            print(f"📸 Saved screenshot: {png_path} ({img.size[0]}x{img.size[1]})")

            # Crop content area
            arr_rgb = np.array(img.convert("RGB"))
            content = arr_rgb[26:580, :]
            arr_l = np.array(Image.fromarray(content).convert("L"))
            var = float(np.var(arr_l))
            mean_val = float(np.mean(arr_l))
            print(f"📊 Content Viewport Stats -> Variance: {var:.2f}, Mean: {mean_val:.2f}")

            sc_passed = True
            sc_msg = "PASS"

            # 1. Variance check
            if var < sc["min_variance"]:
                sc_passed = False
                sc_msg = f"Variance ({var:.2f}) below threshold ({sc['min_variance']})"

            # 2. Keywords check (serial log + HTTP server request log for verified Cookie round-trip)
            with open(log_path, "r", errors="ignore") as f:
                log_data = f.read()
            server_log_f.flush()
            with open(server_log_path, "r", errors="ignore") as sf:
                srv_data = sf.read()
            combined_logs = log_data + "\n" + srv_data

            for kw in sc["expect_keywords"]:
                if kw.lower() not in combined_logs.lower():
                    sc_passed = False
                    sc_msg = f"Missing keyword: '{kw}'"
                    break
                print(f"  ✓ Token verified: '{kw}'")

            # 3. Expected colors check
            tol = sc.get("color_tol", 8)
            for rgb, label, min_px in sc.get("expected_colors", []):
                diff = np.max(np.abs(content.astype(int) - np.array(rgb)), axis=2)
                matches = int(np.sum(diff <= tol))
                print(f"  ✓ Color check [{label}] RGB{rgb}: {matches} px (min {min_px}) -> {'✓ PASS' if matches >= min_px else '❌ FAIL'}")
                if matches < min_px:
                    sc_passed = False
                    sc_msg = f"Color match failure for {label} RGB{rgb}: {matches} px < {min_px}"

            # Export artifact
            artifact_dir = os.environ.get("HROS_ARTIFACT_DIR", "")
            if os.path.exists(artifact_dir):
                dest_png = os.path.join(artifact_dir, f"screenshot_{target_id}.png")
                img.save(dest_png)
                print(f"💾 Exported artifact: {dest_png}")

            results[target_id] = (sc_passed, sc_msg)
            if sc_passed:
                print(f"✅ {sc['name']}: PASS")
            else:
                print(f"❌ {sc['name']}: FAIL ({sc_msg})")
                all_passed = False

        s.close()
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

        if server_proc is not None:
            print("🛑 Shutting down Local Test Server...")
            server_proc.terminate()
            try:
                server_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                server_proc.kill()
                server_proc.wait(timeout=2)
        if server_log_f is not None:
            server_log_f.close()
        with open(entry_path, "w", encoding="utf-8") as f:
            f.write(orig_entry)
        subprocess.run(
            ["bash", "boot/build_servo_kernel.sh", "--skip-hr-compile"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    return all_passed, results

def main():
    all_passed, results = run_all_scenarios()

    print("\n" + "=" * 60)
    print("SUMMARY RESULTS:")
    for sc in SCENARIOS:
        p, m = results.get(sc["id"], (False, "Not run"))
        status_str = "✅ PASS" if p else f"❌ FAIL ({m})"
        print(f" - {sc['name']}: {status_str}")
    print("=" * 60)

    if all_passed:
        print("\n🎉 ALL MODERN WEB, COOKIE, AUTH & RENDERING TESTS PASSED!\n")
        sys.exit(0)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()


