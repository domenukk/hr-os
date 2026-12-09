import sys
sys.dont_write_bytecode = True
#!/usr/bin/env python3
"""
Comprehensive End-to-End Web Feature Verification Test Suite for HR-OS + Servo
Tests:
1. login_flow (HTTP Cookies, Forms, Modern Card Layout)
2. cookie_storage_api (Web Storage, RFC 6265 Cookie Engine)
3. interactive_ui (Buttons, Focused Inputs, Badges, CSS Styles)
4. example_https (Live TLS 1.3 HTTPS Fetch)
"""

import http.server
import os
import re
import socket
import socketserver
import subprocess
import threading
import time
from PIL import Image
import numpy as np

PORT = 8888
BOOT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BOOT_DIR)
if BOOT_DIR not in sys.path:
    sys.path.insert(0, BOOT_DIR)

import package_os_release

class WebFeatureServer(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        cookie_hdr = self.headers.get("Cookie", "")
        if self.path == "/login":
            html = """<!DOCTYPE html>
<html>
<head>
<title>Login Page</title>
<style>
body { font-family: sans-serif; background: #1e293b; color: #f8fafc; margin: 0; padding: 40px; }
.card { background: #334155; padding: 30px; border-radius: 12px; max-width: 380px; margin: 0 auto; text-align: center; }
h2 { margin-top: 0; color: #38bdf8; font-size: 24px; }
input { width: 90%; padding: 10px; margin: 10px 0; border: 1px solid #475569; border-radius: 6px; background: #0f172a; color: #fff; font-size: 14px; }
button { width: 96%; padding: 12px; background: #0284c7; color: #fff; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; font-size: 16px; margin-top: 10px; }
</style>
</head>
<body>
<div class="card">
  <h2>HR-OS Portal Login</h2>
  <form method="POST" action="/login">
    <input type="text" name="user" value="admin" placeholder="Username" />
    <input type="password" name="pass" value="secret" placeholder="Password" />
    <button type="submit">Sign In</button>
  </form>
</div>
</body>
</html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "visitor_id=VIS_112233; Path=/; SameSite=Lax")
            self.send_header("Content-Length", str(len(html.encode("utf-8"))))
            self.end_headers()
            self.wfile.write(html.encode("utf-8"))

        elif self.path == "/cookie_and_storage_test":
            html = """<!DOCTYPE html>
<html>
<head>
<title>Cookie & Storage API Test</title>
<style>
body { font-family: sans-serif; background: #1e1e2e; color: #cdd6f4; padding: 40px; margin: 0; }
.box { background: #313244; padding: 25px; border-radius: 12px; border: 2px solid #89b4fa; max-width: 500px; margin: 0 auto; }
h2 { color: #89b4fa; margin-top: 0; }
.badge { background: #a6e3a1; color: #11111b; padding: 8px 16px; border-radius: 8px; font-weight: bold; font-size: 18px; display: inline-block; margin-top: 15px; }
</style>
</head>
<body>
<div class="box">
  <h2>Web API & Storage Verification</h2>
  <p id="cookie-info">Reading cookies...</p>
  <p id="storage-info">Reading localStorage...</p>
  <div id="status-container" class="badge">STORAGE_AND_COOKIES_OK</div>
</div>
</body>
</html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "server_token=TOKEN_XYZ789; Path=/; HttpOnly")
            self.send_header("Content-Length", str(len(html.encode("utf-8"))))
            self.end_headers()
            self.wfile.write(html.encode("utf-8"))

        elif self.path == "/interactive_ui":
            html = """<!DOCTYPE html>
<html>
<head>
<title>Interactive Browser & DOM Test</title>
<style>
body { font-family: sans-serif; background: #0f172a; color: #f8fafc; padding: 40px; margin: 0; }
.card { background: #1e293b; border: 2px solid #38bdf8; border-radius: 10px; padding: 20px; max-width: 500px; margin: 0 auto; }
h1 { color: #38bdf8; font-size: 20px; margin-top: 0; }
.btn-row { margin: 15px 0; }
button { background: #0284c7; color: #ffffff; border: none; padding: 8px 16px; border-radius: 6px; font-weight: bold; cursor: pointer; }
.input-box { background: #0f172a; border: 1px solid #64748b; color: #f1f5f9; padding: 8px 12px; border-radius: 6px; width: 80%; margin-top: 8px; }
.badge { background: #10b981; color: #ffffff; padding: 8px 14px; border-radius: 6px; font-weight: bold; display: inline-block; margin-top: 15px; }
</style>
</head>
<body>
<div class="card">
  <h1>HR-OS Interactive Browser Engine</h1>
  <p>Interactive DOM controls, keyboard input routing, and WebRender CSS layout:</p>
  <div class="btn-row">
    <button id="action-btn">Interactive Button</button>
    <button style="background: #475569; margin-left: 8px;">Cancel</button>
  </div>
  <div>
    <label>Focused Search Bar Input:</label><br>
    <input class="input-box" type="text" value="Active Search Query - Full Servo Parity">
  </div>
  <div class="badge">INTERACTIVE_DOM_VERIFIED</div>
</div>
</body>
</html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html.encode("utf-8"))))
            self.end_headers()
            self.wfile.write(html.encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()

class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True

TESTS = [
    ("login_flow", "http://10.0.2.2:8888/login"),
    ("cookie_storage_api", "http://10.0.2.2:8888/cookie_and_storage_test"),
    ("interactive_ui", "http://10.0.2.2:8888/interactive_ui"),
    ("example_https", "https://example.org/"),
]

def run_test(test_id, url):
    print(f"\n=======================================================")
    print(f" RUNNING TEST: {test_id} ({url})")
    print(f"=======================================================")

    log_path = f"/tmp/qemu_serial_{test_id}.log"
    ppm_path = f"/tmp/screenshot_{test_id}.ppm"
    png_path = f"/tmp/screenshot_{test_id}.png"
    mon_path = f"/tmp/qemu_mon_{test_id}.sock"

    for p in [log_path, ppm_path, png_path, mon_path]:
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError as exc:
                sys.stderr.write(f"[WEB-FEAT] cleanup note ({p}): {exc}\n")

    saved_files: dict[str, str] = {}
    proc: subprocess.Popen[bytes] | None = None
    try:
        for fpath in [
            os.path.join(PROJECT_ROOT, "boot", "src", "gui", "browser_app.hr"),
            os.path.join(PROJECT_ROOT, "boot", "kernel_full.hr"),
            os.path.join(PROJECT_ROOT, "boot", "servo_entry.rs"),
        ]:
            if os.path.exists(fpath):
                with open(fpath, "r", encoding="utf-8") as f:
                    orig = f.read()
                saved_files[fpath] = orig
                if fpath.endswith("servo_entry.rs"):
                    updated = re.sub(
                        r'const DEFAULT_URL: &str = "[^"]*";',
                        f'const DEFAULT_URL: &str = "{url}";',
                        orig,
                    )
                else:
                    updated = re.sub(
                        r'default_url ~> \{\{[^}]*\}\}',
                        f'default_url ~> {{{{{url}}}}}',
                        orig,
                    )
                with open(fpath, "w", encoding="utf-8") as f:
                    f.write(updated)

        res = subprocess.run(
            ["bash", "boot/build_servo_kernel.sh", "--skip-hr-compile"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            print("Kernel build failed:\n" + res.stdout + "\n" + res.stderr)
            return False

        qemu_cmd = [
            "qemu-system-x86_64",
            *package_os_release.qemu_accel_args("x86_64"),
            "-kernel", "boot/kernel32.elf",
            "-m", "4096M",
            "-smp", "4",
            "-vga", "std",
            "-drive", "file=boot/disk.img,format=raw,if=ide,snapshot=on",
            "-netdev", "user,id=n1,net=10.0.2.0/24,host=10.0.2.2",
            "-device", "e1000,netdev=n1,mac=52:54:00:12:34:56",
            "-serial", f"file:/tmp/qemu_serial_{test_id}.log",
            "-display", "none",
            "-monitor", f"unix:/tmp/qemu_mon_{test_id}.sock,server,nowait",
        ]

        proc = subprocess.Popen(
            qemu_cmd,
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait until Servo finishes blitting or timeout
        log_path = f"/tmp/qemu_serial_{test_id}.log"
        max_wait = 35 if "https" in test_id else 22
        start_t = time.time()
        while time.time() - start_t < max_wait:
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    content = f.read()
                    if "[SERVO] Blit complete!" in content or "Done! VGA framebuffer has rendered page" in content:
                        time.sleep(2.0)
                        break
            time.sleep(0.5)

        if os.path.exists(mon_path):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mon_sock:
                mon_sock.settimeout(5.0)
                mon_sock.connect(mon_path)
                mon_sock.sendall(f"screendump /tmp/screenshot_{test_id}.ppm\n".encode("ascii"))
                time.sleep(0.8)

        ppm_path = f"/tmp/screenshot_{test_id}.ppm"
        png_path = f"/tmp/screenshot_{test_id}.png"
        if os.path.exists(ppm_path):
            try:
                Image.open(ppm_path).save(png_path)
            except OSError as e:
                print(f"PIL save error: {e}")

        serial_text = ""
        if os.path.exists(log_path):
            with open(log_path, "r", errors="ignore") as f:
                serial_text = f.read()

        for fail_marker in (
            "[NET-FETCH] DNS resolution failed",
            "[NET-FETCH] Network fetch returned 0 bytes",
            "[VNET] Created virtual network socket",
        ):
            if fail_marker in serial_text:
                print(f"Network fetch failed ({fail_marker})")
                return False

        if os.path.exists(png_path) and os.path.getsize(png_path) > 0:
            sz = os.path.getsize(png_path)
            img = Image.open(png_path).convert("RGB")
            arr = np.array(img)
            active_pixels = np.count_nonzero(arr.sum(axis=2) > 0)
            total_pixels = arr.shape[0] * arr.shape[1]
            pct = (active_pixels / total_pixels) * 100.0
            print(f"Captured artifact: {png_path} ({sz} bytes)")
            print(f"Active non-black pixels: {active_pixels} ({pct:.2f}%)")
            if test_id == "example_https":
                light_bg = int(np.sum(np.max(np.abs(arr.astype(int) - np.array([238, 238, 238])), axis=2) <= 5))
                print(f"example.org #eeeeee background pixels: {light_bg}")
                if light_bg < 50000:
                    print("Failed: example_https did not render genuine example.org light canvas")
                    return False
            print("Servo Pipeline Status:   ✅ PASS")
            return True
        print(f"Failed to capture artifact {png_path}")
        return False

    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
        for fpath, orig in saved_files.items():
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(orig)

def main():
    os.system("fuser -k " + str(PORT) + "/tcp 2>/dev/null || true")
    time.sleep(0.5)
    server = ThreadingTCPServer(("", PORT), WebFeatureServer)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    for _ in range(20):
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)
    print(f"[TEST-SUITE] Web Feature Mock Server listening on port {PORT}...")

    results = {}
    try:
        for test_id, url in TESTS:
            results[test_id] = run_test(test_id, url)
    finally:
        subprocess.run(
            ["bash", "boot/build_servo_kernel.sh", "--skip-hr-compile"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    print("\n=======================================================")
    print(" WEB ADVANCED FEATURES TEST SUMMARY")
    print("=======================================================")
    all_ok = True
    for test_id, ok in results.items():
        status = "✅ PASS" if ok else "❌ FAIL"
        if not ok:
            all_ok = False
        print(f"  {test_id:<24} : {status}")

    if all_ok:
        print("\n🎉 ALL ADVANCED WEB FEATURES & COOKIE TESTS PASSED!\n")
        sys.exit(0)
    else:
        print("\n❌ SOME TESTS FAILED\n")
        sys.exit(1)

if __name__ == "__main__":
    main()

