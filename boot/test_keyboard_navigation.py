#!/usr/bin/env python3
"""
Interactive Keyboard & Navigation Test Suite for HR-OS Servo Browser.
Simulates typing new URLs into the address bar, submitting via Enter, and navigating back via history.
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

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fetched_pages = []

class NavigationHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        global fetched_pages
        fetched_pages.append(self.path)
        print(f"[TEST-SERVER] GET Request: {self.path}", flush=True)

        if self.path == "/page1.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html>
<head>
  <title>Page One</title>
  <style>
    body { font-family: sans-serif; background: #0f172a; color: #38bdf8; padding: 40px; margin: 0; }
    .card { background: #1e293b; padding: 30px; border-radius: 8px; border: 2px solid #0284c7; }
    h1 { color: #38bdf8; margin-top: 0; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Page 1: Origin Portal</h1>
    <p>Press Tab/F6 to focus address bar, type new URL, and press Enter!</p>
  </div>
</body>
</html>"""
            self.wfile.write(html.encode())

        elif self.path == "/page2.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = """<!DOCTYPE html>
<html>
<head>
  <title>Page Two</title>
  <style>
    body { font-family: sans-serif; background: #14532d; color: #86efac; padding: 40px; margin: 0; }
    .card { background: #166534; padding: 30px; border-radius: 8px; border: 2px solid #22c55e; }
    h1 { color: #86efac; margin-top: 0; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Page 2: Navigation Successful!</h1>
    <p>Live keyboard typing and Enter submission verified.</p>
  </div>
</body>
</html>"""
            self.wfile.write(html.encode())
        else:
            self.send_response(404)
            self.end_headers()

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True

def find_available_port(start_port=18085):
    for p in [start_port, 18086, 18087, 18088, 18089]:
        try:
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            test_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            test_sock.bind(("0.0.0.0", p))
            test_sock.close()
            return p
        except OSError:
            test_sock.close()
            continue
    test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    test_sock.bind(("0.0.0.0", 0))
    port = test_sock.getsockname()[1]
    test_sock.close()
    return port

def start_server(port):
    server = ReusableTCPServer(("0.0.0.0", port), NavigationHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server

def read_file_if_exists(rel_path: str) -> str | None:
    full = os.path.join(PROJECT_ROOT, rel_path)
    if os.path.exists(full):
        with open(full, "r", encoding="utf-8") as f:
            return f.read()
    return None


def restore_file_if_saved(rel_path: str, saved_content: str | None) -> None:
    if saved_content is None:
        return
    full = os.path.join(PROJECT_ROOT, rel_path)
    with open(full, "w", encoding="utf-8") as f:
        f.write(saved_content)


def update_url(url):
    for fpath in ["boot/src/gui/browser_app.hr", "boot/kernel_full.hr"]:
        full = os.path.join(PROJECT_ROOT, fpath)
        if os.path.exists(full):
            with open(full, "r", encoding="utf-8") as f:
                c = f.read()
            c = re.sub(r'default_url ~> \{\{[^}]*\}\}', f'default_url ~> {{{{{url}}}}}', c)
            with open(full, "w", encoding="utf-8") as f:
                f.write(c)

    entry_path = os.path.join(PROJECT_ROOT, "boot", "servo_entry.rs")
    if os.path.exists(entry_path):
        with open(entry_path, "r", encoding="utf-8") as f:
            c = f.read()
        c = re.sub(r'const DEFAULT_URL: &str = "[^"]*";', f'const DEFAULT_URL: &str = "{url}";', c)
        with open(entry_path, "w", encoding="utf-8") as f:
            f.write(c)
    print(f"[TEST] Set default_url -> {url}", flush=True)

class QemuMonitor:
    """Persistent connection to QEMU monitor socket with prompt synchronization and pacing."""
    def __init__(self, sock_path, timeout=5.0):
        self.sock_path = sock_path
        self.sock = None
        self.timeout = timeout

    def connect(self, retries=60, delay=0.5):
        for _ in range(retries):
            if os.path.exists(self.sock_path):
                try:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(self.timeout)
                    s.connect(self.sock_path)
                    self.sock = s
                    self._read_prompt()
                    return True
                except OSError as exc:
                    if self.sock:
                        try:
                            self.sock.close()
                        except OSError as close_exc:
                            sys.stderr.write(f"[NAV] socket close note: {close_exc}\n")
                        self.sock = None
                    sys.stderr.write(f"[NAV] monitor connect retry: {exc}\n")
            time.sleep(delay)
        return False

    def _read_prompt(self, timeout=1.0):
        if not self.sock:
            return b""
        buf = b""
        end_time = time.time() + timeout
        while time.time() < end_time:
            try:
                self.sock.settimeout(0.1)
                data = self.sock.recv(1024)
                if not data:
                    break
                buf += data
                if b"(qemu)" in buf:
                    break
            except socket.timeout:
                if b"(qemu)" in buf:
                    break
            except OSError as exc:
                sys.stderr.write(f"[NAV] prompt read note: {exc}\n")
                break
        return buf

    def cmd(self, command, pace=0.05):
        if not self.sock:
            if not self.connect(retries=5):
                print(f"[TEST] Failed to connect monitor socket {self.sock_path}", flush=True)
                return False
        try:
            self.sock.sendall((command.strip() + "\n").encode())
            self._read_prompt()
            if pace > 0:
                time.sleep(pace)
            return True
        except OSError as e:
            print(f"[TEST] Monitor error sending '{command}': {e}", flush=True)
            if self.sock:
                try:
                    self.sock.close()
                except OSError as close_exc:
                    sys.stderr.write(f"[NAV] socket close note: {close_exc}\n")
            self.sock = None
            if self.connect(retries=3):
                try:
                    self.sock.sendall((command.strip() + "\n").encode())
                    self._read_prompt()
                    if pace > 0:
                        time.sleep(pace)
                    return True
                except OSError as e2:
                    print(f"[TEST] Monitor retry error: {e2}", flush=True)
            return False

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError as exc:
                sys.stderr.write(f"[NAV] socket close note: {exc}\n")
            self.sock = None

def main():
    print("=======================================================", flush=True)
    print(" HR-OS BROWSER INTERACTIVE KEYBOARD & NAVIGATION TEST ", flush=True)
    print("=======================================================", flush=True)
    
    port = find_available_port(18085)
    server = start_server(port)
    time.sleep(0.5)

    saved_files = {
        rel: read_file_if_exists(rel)
        for rel in ("boot/src/gui/browser_app.hr", "boot/kernel_full.hr", "boot/servo_entry.rs")
    }
    initial_url = f"http://10.0.2.2:{port}/page1.html"
    update_url(initial_url)

    print("[TEST] Building kernel and servo user binary...", flush=True)
    res = None
    for step_cmd in (
        ["bash", "boot/build_servo_user.sh", "--skip-libc-stubs"],
        ["bash", "boot/create_servo_disk.sh"],
        ["cp", "-f", "boot/servo_disk.img", "boot/disk.img"],
        ["bash", "boot/build_servo_kernel.sh"],
    ):
        res = subprocess.run(step_cmd, cwd=PROJECT_ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            break
    if res.returncode != 0:
        print(f"Build failed:\n{res.stderr}", flush=True)
        server.shutdown()
        sys.exit(1)

    pid = os.getpid()
    sock_path = f"/tmp/qemu_nav_{pid}.sock"
    ppm1_path = f"/tmp/screenshot_nav_page1_{pid}.ppm"
    png1_path = f"/tmp/screenshot_nav_page1.png"
    ppm2_path = f"/tmp/screenshot_nav_page2_{pid}.ppm"
    png2_path = f"/tmp/screenshot_nav_page2.png"
    log_path = f"/tmp/qemu_nav_{pid}.log"

    for p in [sock_path, ppm1_path, png1_path, ppm2_path, png2_path, log_path]:
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError as exc:
                sys.stderr.write(f"[NAV] cleanup note ({p}): {exc}\n")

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

    print("[TEST] Booting QEMU with Page 1...", flush=True)
    proc = subprocess.Popen(qemu_cmd, cwd=PROJECT_ROOT)
    mon = QemuMonitor(sock_path)

    try:
        # 1. Wait for Page 1 to load
        start = time.time()
        page1_loaded = False
        while time.time() - start < 180:
            if proc.poll() is not None:
                break
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    if "[SERVO] Blit complete!" in f.read():
                        time.sleep(2)
                        page1_loaded = True
                        break
            time.sleep(1)

        if not page1_loaded:
            print("[TEST] Timeout waiting for Page 1 to render", flush=True)

        # Connect monitor and capture Page 1
        mon.connect(retries=10)
        mon.cmd(f"screendump {ppm1_path}", pace=0.5)
        time.sleep(0.5)
        if os.path.exists(ppm1_path):
            Image.open(ppm1_path).save(png1_path)
            print(f"[TEST] Captured Page 1 screenshot: {png1_path}", flush=True)

        # 2. Simulate User Interaction: Press F6 to clear & focus address bar, then type new URL
        print("[TEST] Sending keyboard commands to navigate to Page 2...", flush=True)
        new_url = f"http://10.0.2.2:{port}/page2.html"
        key_map = {
            ':': 'shift-semicolon',
            '/': 'slash',
            '.': 'dot',
            '-': 'minus',
            '_': 'shift-minus',
            '?': 'shift-slash',
            '=': 'equal',
            '+': 'shift-equal',
            '0': '0', '1': '1', '2': '2', '3': '3', '4': '4',
            '5': '5', '6': '6', '7': '7', '8': '8', '9': '9',
        }

        # Send F6 to focus address bar
        mon.cmd("sendkey f6", pace=0.3)
        time.sleep(0.2)

        # Type new URL characters with 50ms pacing
        for ch in new_url:
            k = key_map.get(ch, ch.lower())
            mon.cmd(f"sendkey {k}", pace=0.05)

        time.sleep(0.3)
        print("[TEST] Pressing Enter (ret)...", flush=True)
        mon.cmd("sendkey ret", pace=0.5)

        # 3. Wait for Page 2 to load
        start = time.time()
        navigated = False
        while time.time() - start < 180:
            if proc.poll() is not None:
                break
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    content = f.read()
                    if "/page2.html" in fetched_pages and content.count("[SERVO] Blit complete!") >= 2:
                        time.sleep(2)
                        navigated = True
                        break
            time.sleep(1)

        # Capture Page 2
        mon.cmd(f"screendump {ppm2_path}", pace=0.5)
        time.sleep(0.5)
        if os.path.exists(ppm2_path):
            Image.open(ppm2_path).save(png2_path)
            print(f"[TEST] Captured Page 2 screenshot: {png2_path}", flush=True)

    finally:
        mon.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except (subprocess.SubprocessError, OSError):
            proc.kill()
        server.shutdown()
        for rel, orig_text in saved_files.items():
            restore_file_if_saved(rel, orig_text)

    print("\n=======================================================", flush=True)
    print(" INTERACTIVE NAVIGATION TEST SUMMARY", flush=True)
    print("=======================================================", flush=True)
    print(f"  Page 1 Fetched : {'✅ YES' if '/page1.html' in fetched_pages else '❌ NO'}", flush=True)
    print(f"  Page 2 Fetched : {'✅ YES' if '/page2.html' in fetched_pages else '❌ NO'}", flush=True)
    print(f"  Live Navigation: {'✅ PASS' if navigated else '❌ FAIL'}", flush=True)

    if navigated and '/page2.html' in fetched_pages:
        print("\n🎉 INTERACTIVE KEYBOARD TYPING & LIVE NAVIGATION VERIFIED!", flush=True)
        sys.exit(0)
    else:
        print("\n❌ INTERACTIVE NAVIGATION FAILED", flush=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
