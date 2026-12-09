#!/usr/bin/env python3
"""
Comprehensive Login, Cookie, and Web Feature Test Suite for HR-OS Servo.
Runs a local mock authentication & feature server and validates browser engine behavior in QEMU.
"""

import http.server
import socketserver
import threading
import time
import os
import sys
sys.dont_write_bytecode = True
import subprocess
import socket
import re
from PIL import Image
import numpy as np

PORT = 18080
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
received_cookies = []
post_requests = []

class MockAuthHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Quiet standard server logging to keep test output clean
        pass

    def do_GET(self):
        global received_cookies
        cookie_hdr = self.headers.get('Cookie', '')
        if cookie_hdr:
            received_cookies.append(cookie_hdr)
            print(f"[TEST-SERVER] Received Cookie Header: {cookie_hdr}")

        if self.path == "/login":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html>
<head>
  <title>HR-OS Login Portal</title>
  <style>
    body { font-family: sans-serif; background: #1e1e2f; color: #ffffff; padding: 40px; margin: 0; }
    .card { background: #27293d; padding: 30px; border-radius: 10px; max-width: 400px; margin: 0 auto; box-shadow: 0 4px 15px rgba(0,0,0,0.5); }
    h2 { color: #e14eca; margin-top: 0; text-align: center; }
    .btn { background: #e14eca; color: white; border: none; padding: 10px 20px; border-radius: 5px; font-weight: bold; cursor: pointer; width: 100%; }
    .field { margin-bottom: 15px; }
    label { display: block; margin-bottom: 5px; font-size: 14px; }
    input { width: 100%; padding: 8px; border-radius: 4px; border: 1px solid #3d426b; background: #1a1a2e; color: white; box-sizing: border-box; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Secure Login Portal</h2>
    <form action="/login" method="POST">
      <div class="field">
        <label>Username</label>
        <input type="text" name="username" value="admin" />
      </div>
      <div class="field">
        <label>Password</label>
        <input type="password" name="password" value="hros2026" />
      </div>
      <button class="btn" type="submit">Sign In</button>
    </form>
  </div>
</body>
</html>"""
            self.wfile.write(html.encode())

        elif self.path == "/dashboard":
            if "session_token=auth_token_secret_9988" in cookie_hdr:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Set-Cookie", "dashboard_visit=true; Path=/; SameSite=Lax")
                self.end_headers()
                html = """<!DOCTYPE html>
<html>
<head>
  <title>Admin Dashboard</title>
  <style>
    body { font-family: sans-serif; background: #0f172a; color: #f8fafc; padding: 30px; margin: 0; }
    .header { border-bottom: 2px solid #3b82f6; padding-bottom: 15px; margin-bottom: 20px; }
    .badge { background: #10b981; color: white; padding: 4px 12px; border-radius: 15px; font-size: 13px; font-weight: bold; }
    .card { background: #1e293b; padding: 25px; border-radius: 8px; border: 1px solid #334155; }
    h1 { color: #60a5fa; margin: 0 0 10px 0; }
    p { font-size: 16px; line-height: 1.5; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="header">
    <h1>Administrator Portal <span class="badge">Authenticated Session</span></h1>
  </div>
  <div class="card">
    <h3>&#128274; Cookie Authentication Success</h3>
    <p>Session Verified: <strong>auth_token_secret_9988</strong></p>
    <p>Advanced Features: <strong>CookieStore, LocalStorage, WebCrypto active</strong></p>
  </div>
  <script>
    localStorage.setItem('session_user', 'admin');
    document.cookie = 'js_cookie=active_state; path=/';
  </script>
</body>
</html>"""
                self.wfile.write(html.encode())
            else:
                self.send_response(401)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>401 Unauthorized - Missing Cookie</h1></body></html>")

        elif self.path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            
            chunks = [
                b"<!DOCTYPE html><html><head><title>Chunked Test</title><style>",
                b"body{background:#022c22;color:#6ee7b7;font-family:sans-serif;padding:30px;}",
                b".box{background:#064e3b;padding:20px;border-radius:8px;border:1px solid #059669;}",
                b"</style></head><body><div class=\"box\">",
                b"<h1>Chunked Transfer Stream Complete</h1>",
                b"<p>This page was streamed via HTTP 1.1 Chunked Transfer Encoding.</p>",
                b"</div></body></html>"
            ]
            for chunk in chunks:
                self.wfile.write(f"{len(chunk):X}\r\n".encode())
                self.wfile.write(chunk)
                self.wfile.write(b"\r\n")
            self.wfile.write(b"0\r\n\r\n")

        elif self.path == "/set_cookie_and_redirect":
            self.send_response(303)
            self.send_header("Set-Cookie", "session_token=auth_token_secret_9988; Path=/; HttpOnly")
            self.send_header("Location", "/dashboard")
            self.end_headers()

        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>HR-OS Test Server Root</h1></body></html>")

    def do_POST(self):
        global post_requests
        content_len = int(self.headers.get('Content-Length', 0))
        post_body = self.rfile.read(content_len).decode('utf-8', errors='ignore')
        post_requests.append((self.path, post_body))
        print(f"[TEST-SERVER] Received POST {self.path}: {post_body}")

        if self.path == "/login":
            # Successful login sets auth cookie and redirects to dashboard
            self.send_response(303)
            self.send_header("Set-Cookie", "session_token=auth_token_secret_9988; Path=/; HttpOnly")
            self.send_header("Location", "/dashboard")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"POST OK")

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True

def start_server():
    server = ReusableTCPServer(("0.0.0.0", PORT), MockAuthHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server

def update_url(url):
    for fpath in ["boot/src/gui/browser_app.hr", "boot/kernel_full.hr"]:
        full = os.path.join(PROJECT_ROOT, fpath)
        if os.path.exists(full):
            with open(full, "r") as f:
                c = f.read()
            c = re.sub(r'default_url ~> \{\{[^}]*\}\}', f'default_url ~> {{{{{url}}}}}', c)
            with open(full, "w") as f:
                f.write(c)

    entry_path = os.path.join(PROJECT_ROOT, "boot", "servo_entry.rs")
    if os.path.exists(entry_path):
        with open(entry_path, "r") as f:
            c = f.read()
        c = re.sub(r'const DEFAULT_URL: &str = "[^"]*";', f'const DEFAULT_URL: &str = "{url}";', c)
        with open(entry_path, "w") as f:
            f.write(c)
    print(f"[TEST] Set default_url -> {url}")

def build_kernel():
    print("[TEST] Building kernel with libc_stubs...")
    cmd = ["bash", "boot/build_servo_kernel.sh"]
    for attempt in range(3):
        res = subprocess.run(cmd, cwd=PROJECT_ROOT, capture_output=True, text=True)
        if res.returncode == 0:
            return True
        print(f"[TEST] Build attempt {attempt+1} failed, retrying in 1s...")
        time.sleep(1)
    print(f"[TEST] Build failed after 3 attempts:\n{res.stdout}\n{res.stderr}")
    return False

def run_qemu_test(name, target_url, expect_cookie=False):
    sock_path = f"/tmp/qemu_{name}_{os.getpid()}.sock"
    ppm_path = f"/tmp/screenshot_{name}.ppm"
    png_path = f"/tmp/screenshot_{name}.png"
    log_path = f"/tmp/qemu_{name}.log"

    for p in [sock_path, ppm_path, png_path, log_path]:
        if os.path.exists(p): os.remove(p)

    update_url(target_url)
    if not build_kernel():
        return False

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

    print(f"[TEST] Launching QEMU for '{name}' -> {target_url}")
    proc = subprocess.Popen(qemu_cmd, cwd=PROJECT_ROOT)

    start = time.time()
    while time.time() - start < 60:
        if proc.poll() is not None: break
        if os.path.exists(log_path):
            with open(log_path, "r", errors="ignore") as f:
                content = f.read()
                if "[SERVO] Blit complete!" in content:
                    time.sleep(2)
                    break
        time.sleep(2)

    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        s.sendall(f"screendump {ppm_path}\n".encode())
        s.close()
        time.sleep(2)
    except Exception as e:
        print(f"[TEST] Screendump note: {e}")

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)

    passed = False
    if os.path.exists(ppm_path):
        img = Image.open(ppm_path)
        img.save(png_path)
        arr = np.array(img.convert('RGB'))
        non_black = int(np.sum(np.max(arr, axis=2) > 10))
        print(f"[TEST] Captured {png_path} ({os.path.getsize(png_path)} bytes, non-black pixels: {non_black}/480000)")
        if non_black > 200000:
            passed = True

    with open(log_path, "r", errors="ignore") as f:
        log_txt = f.read()

    if expect_cookie:
        cookie_saved = "[COOKIE] Stored cookie:" in log_txt
        cookie_sent = "Cookie:" in log_txt or any("session_token" in c for c in received_cookies)
        print(f"[TEST] Cookie Stored in Jar: {cookie_saved}, Cookie Sent: {cookie_sent}")
        passed = passed and (cookie_saved or cookie_sent)

    print(f"[TEST] Result for '{name}': {'✅ PASS' if passed else '❌ FAIL'}")
    return passed

def main():
    print("=======================================================")
    print(" HR-OS BROWSER AUTH, COOKIE & FEATURE TEST SUITE ")
    print("=======================================================")
    server = start_server()
    time.sleep(1)

    # Test 1: Chunked Transfer Encoding Decoding
    chunked_ok = run_qemu_test("test_chunked", "http://10.0.2.2:18080/chunked")

    # Test 2: Cookie Set & Redirect to Authenticated Dashboard
    auth_ok = run_qemu_test("test_auth_redirect", "http://10.0.2.2:18080/set_cookie_and_redirect", expect_cookie=True)

    # Test 3: Login Portal Page
    login_ok = run_qemu_test("test_login_page", "http://10.0.2.2:18080/login")

    print("\n=======================================================")
    print(" TEST SUITE SUMMARY ")
    print("=======================================================")
    print(f"  Chunked Transfer Encoding : {'✅ PASS' if chunked_ok else '❌ FAIL'}")
    print(f"  Cookie Jar & Auth Redirect : {'✅ PASS' if auth_ok else '❌ FAIL'}")
    print(f"  Secure Login Portal Page   : {'✅ PASS' if login_ok else '❌ FAIL'}")

    all_passed = chunked_ok and auth_ok and login_ok
    if all_passed:
        print("\n🎉 ALL ADVANCED BROWSING & AUTHENTICATION TESTS PASSED!")
        sys.exit(0)
    else:
        print("\n❌ SOME TESTS FAILED")
        sys.exit(1)

if __name__ == "__main__":
    main()
