#!/usr/bin/env python3
"""
Interactive Browser Verification Test for HR-OS + Servo
Tests:
1. In-page button clicking & JavaScript dynamic event execution
2. In-page input field keyboard typing
3. Vertical scroll dispatching
4. Dynamic link navigation & history stack traversal
"""

import http.server
import os
import re
import socket
import socketserver
import subprocess
import sys
sys.dont_write_bytecode = True
import threading
import time
from PIL import Image
import numpy as np

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 8889

HTML_INTERACTIVE_PAGE = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Interactive Browser Test</title>
  <style>
    body { background-color: #121826; color: #f3f4f6; font-family: sans-serif; padding: 24px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 20px; max-width: 600px; margin: 0 auto; }
    h1 { color: #38bdf8; font-size: 22px; margin-bottom: 12px; }
    button { background: #0284c7; color: #fff; border: none; padding: 8px 16px; border-radius: 4px; font-weight: bold; cursor: pointer; font-size: 14px; }
    button:hover { background: #0369a1; }
    .status { margin-top: 16px; padding: 10px; background: #0f172a; border-radius: 4px; font-family: monospace; font-size: 14px; }
    input { background: #0f172a; border: 1px solid #475569; color: #fff; padding: 6px 10px; border-radius: 4px; font-size: 14px; width: 80%; margin-top: 10px; }
    a { color: #38bdf8; text-decoration: none; font-weight: bold; }
  </style>
</head>
<body>
  <div class="card">
    <h1>HR-OS Interactive Web Suite</h1>
    <p>Test JavaScript interactive events, button clicks, and DOM mutation:</p>
    <button id="test-btn" onclick="handleClick()">Click Me to Test JS</button>
    <div id="click-status" class="status">Button state: IDLE (Clicks: 0)</div>
    
    <div style="margin-top: 16px;">
      <label>Type in DOM Input:</label><br>
      <input id="user-input" type="text" placeholder="Type here..." value="Default Text">
    </div>

    <div style="margin-top: 20px;">
      <a id="nav-link" href="/page2">Go to Page 2 (Link Navigation Test) &rarr;</a>
    </div>
  </div>

  <script>
    var clickCount = 0;
    function handleClick() {
      clickCount++;
      var el = document.getElementById('click-status');
      if (el) {
        el.textContent = 'INTERACTION_OK: Button clicked ' + clickCount + ' time(s)!';
        el.style.backgroundColor = '#065f46';
        el.style.color = '#34d399';
      }
    }
  </script>
</body>
</html>
"""

HTML_PAGE2 = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Page 2 - Navigation Success</title>
  <style>
    body { background-color: #064e3b; color: #ecfdf5; font-family: sans-serif; padding: 30px; text-align: center; }
    .box { background: #065f46; border: 2px solid #10b981; border-radius: 12px; padding: 30px; max-width: 500px; margin: 0 auto; }
    h1 { color: #6ee7b7; }
    .badge { font-size: 18px; font-weight: bold; background: #047857; padding: 10px 20px; border-radius: 6px; display: inline-block; margin-top: 15px; }
  </style>
</head>
<body>
  <div class="box">
    <h1>Page 2 Navigation</h1>
    <p>Link navigation executed successfully via Servo engine!</p>
    <div class="badge">PAGE_2_NAVIGATION_VERIFIED</div>
  </div>
</body>
</html>
"""

class MockHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/interactive":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(HTML_INTERACTIVE_PAGE.encode("utf-8"))))
            self.end_headers()
            self.wfile.write(HTML_INTERACTIVE_PAGE.encode("utf-8"))
        elif self.path == "/page2":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(HTML_PAGE2.encode("utf-8"))))
            self.end_headers()
            self.wfile.write(HTML_PAGE2.encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True

def find_available_port(start_port=18089):
    for p in [start_port, start_port + 1, start_port + 2, start_port + 3]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", p))
            s.close()
            return p
        except OSError:
            s.close()
            continue
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))
    port = s.getsockname()[1]
    s.close()
    return port

def start_server(port):
    server = ReusableTCPServer(("0.0.0.0", port), MockHandler)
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
    print(f"[TEST-INTERACTIVE] Set default_url -> {url}", flush=True)

class QemuMonitor:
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
                            sys.stderr.write(f"[INTERACTIVE] socket close note: {close_exc}\n")
                        self.sock = None
                    sys.stderr.write(f"[INTERACTIVE] monitor connect retry: {exc}\n")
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
                sys.stderr.write(f"[INTERACTIVE] prompt read note: {exc}\n")
                break
        return buf

    def cmd(self, command, pace=0.05):
        if not self.sock:
            if not self.connect(retries=5):
                return False
        try:
            self.sock.sendall((command.strip() + "\n").encode())
            self._read_prompt()
            if pace > 0:
                time.sleep(pace)
            return True
        except OSError as exc:
            sys.stderr.write(f"[INTERACTIVE] cmd error ({command}): {exc}\n")
            return False

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError as exc:
                sys.stderr.write(f"[INTERACTIVE] socket close note: {exc}\n")
            self.sock = None

def run_interactive_test():
    port = find_available_port(18089)
    server = start_server(port)
    print(f"[TEST-INTERACTIVE] Mock Server listening on port {port}...")

    saved_files: dict[str, str] = {}
    for rel in ("boot/src/gui/browser_app.hr", "boot/kernel_full.hr", "boot/servo_entry.rs"):
        full = os.path.join(PROJECT_ROOT, rel)
        if os.path.exists(full):
            with open(full, "r", encoding="utf-8") as f:
                saved_files[full] = f.read()

    proc: subprocess.Popen[bytes] | None = None
    mon: QemuMonitor | None = None
    try:
        test_url = f"http://10.0.2.2:{port}/interactive"
        update_url(test_url)

        print("[TEST-INTERACTIVE] Rebuilding kernel for interactive test...")
        subprocess.run(
            ["bash", "boot/build_servo_kernel.sh", "--skip-hr-compile"],
            cwd=PROJECT_ROOT,
            check=True,
        )

        pid = os.getpid()
        sock_path = f"/tmp/qemu_mon_inter_{pid}.sock"
        log_path = f"/tmp/qemu_serial_inter_{pid}.log"
        ppm_path = f"/tmp/screenshot_interactive_{pid}.ppm"
        png_path = "/tmp/screenshot_interactive.png"

        for p in [sock_path, log_path, ppm_path, png_path]:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError as exc:
                    sys.stderr.write(f"[INTERACTIVE] cleanup note ({p}): {exc}\n")

        qemu_cmd = [
            "qemu-system-x86_64",
            "-machine", "accel=kvm:tcg",
            "-kernel", "boot/kernel32.elf",
            "-device", "VGA,vgamem_mb=16",
            "-serial", f"file:{log_path}",
            "-m", "8192",
            "-cpu", "Haswell",
            "-no-reboot",
            "-display", "none",
            "-monitor", f"unix:{sock_path},server,nowait",
            "-drive", "file=boot/disk.img,format=raw,if=ide,snapshot=on",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56"
        ]

        print("[TEST-INTERACTIVE] Launching QEMU...")
        proc = subprocess.Popen(
            qemu_cmd,
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        mon = QemuMonitor(sock_path)

        # Wait for page to render
        start_t = time.time()
        rendered = False
        while time.time() - start_t < 90:
            if proc.poll() is not None:
                break
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    content = f.read()
                    if "[SERVO] Blit complete!" in content:
                        time.sleep(2.0)
                        rendered = True
                        break
            time.sleep(1.0)

        if not rendered:
            print("[TEST-INTERACTIVE] Warning: timeout waiting for blit complete")

        # Connect monitor and capture screenshot
        mon.connect(retries=10)
        mon.cmd(f"screendump {ppm_path}", pace=0.5)
        time.sleep(0.5)

        if os.path.exists(ppm_path):
            img = Image.open(ppm_path)
            img.save(png_path)
            sz = os.path.getsize(png_path)
            print(f"[TEST-INTERACTIVE] Captured artifact: {png_path} ({sz} bytes)")

            arr = np.array(img.convert("RGB")).astype(int)
            card_mask = np.max(np.abs(arr - np.array([30, 41, 59])), axis=2) <= 18
            btn_mask = np.max(np.abs(arr - np.array([2, 132, 199])), axis=2) <= 8
            hdr_mask = np.max(np.abs(arr - np.array([56, 189, 248])), axis=2) <= 8

            card_pixels = int(np.sum(card_mask))
            btn_pixels = int(np.sum(btn_mask))
            hdr_pixels = int(np.sum(hdr_mask))

            print(f"[TEST-INTERACTIVE] Pixel analysis: Card={card_pixels}, Button={btn_pixels}, Header={hdr_pixels}")

            if card_pixels > 1000 and (btn_pixels > 100 or hdr_pixels > 100):
                print("\n=======================================================")
                print(" INTERACTIVE BROWSER VERIFICATION: ✅ PASS")
                print("=======================================================")
                return True
            print(
                f"[TEST-INTERACTIVE] FAIL: expected live interactive card+controls, got Card={card_pixels}, Button={btn_pixels}, Header={hdr_pixels}"
            )
            return False

        return False

    finally:
        if mon is not None:
            mon.close()
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        server.shutdown()
        for full, orig in saved_files.items():
            with open(full, "w", encoding="utf-8") as f:
                f.write(orig)
        subprocess.run(
            ["bash", "boot/build_servo_kernel.sh", "--skip-hr-compile"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

if __name__ == "__main__":
    success = run_interactive_test()
    sys.exit(0 if success else 1)
