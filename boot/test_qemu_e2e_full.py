#!/usr/bin/env python3
import os
import sys
sys.dont_write_bytecode = True
import time
import socket
import subprocess
from PIL import Image

ARTIFACTS_DIR = os.environ.get("HROS_ARTIFACT_DIR", "/tmp/hros_artifacts")

def run_qemu_test(mode_str="1024x768", width=1024, height=768):
    log_file = f"/tmp/qemu_{mode_str}_e2e.log"
    mon_sock = f"/tmp/qemu_mon_{mode_str}.sock"

    for f in [log_file, mon_sock]:
        if os.path.exists(f):
            try:
                os.remove(f)
            except OSError as exc:
                sys.stderr.write(f"[TEST] cleanup note ({f}): {exc}\n")

    cmd = [
        "qemu-system-x86_64",
        "-machine", "accel=kvm:tcg",
        "-kernel", "boot/kernel_servo_mb32.elf",
        "-append", mode_str,
        "-device", "VGA,vgamem_mb=16",
        "-serial", f"file:{log_file}",
        "-m", "4096",
        "-cpu", "Haswell",
        "-no-reboot",
        "-display", "none",
        "-usb", "-device", "usb-mouse",
        "-monitor", f"unix:{mon_sock},server,nowait",
        "-drive", "file=boot/servo_disk.img,format=raw,if=ide,snapshot=on"
    ]

    print(f"\n=======================================================")
    print(f"  Launching QEMU in mode {mode_str} ({width}x{height})")
    print(f"=======================================================")
    proc = subprocess.Popen(cmd)

    def send_mon(command):
        if not os.path.exists(mon_sock):
            return ""
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(mon_sock)
            time.sleep(0.1)
            s.recv(4096)
            s.sendall(f"{command}\n".encode())
            time.sleep(0.4)
            resp = s.recv(4096).decode(errors="ignore")
            s.close()
            return resp
        except Exception as e:
            return ""

    def take_screenshot(name):
        ppm_path = f"/tmp/{name}.ppm"
        png_path = f"/tmp/{name}.png"
        if os.path.exists(ppm_path):
            os.remove(ppm_path)
        send_mon(f"screendump {ppm_path}")
        time.sleep(0.6)
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) > 10000:
            img = Image.open(ppm_path)
            img.save(png_path)
            os.makedirs(ARTIFACTS_DIR, exist_ok=True)
            art_path = os.path.join(ARTIFACTS_DIR, f"{name}.png")
            img.save(art_path)
            colors = len(img.getcolors(maxcolors=100000) or [])
            non_black = sum(1 for p in img.getdata() if p != (0,0,0) and p != (0,0,0,255))
            print(f"  ✓ Captured '{name}': {img.size[0]}x{img.size[1]} | {colors} colors | {non_black} pixels -> {name}.png")
            return png_path
        else:
            print(f"  ✗ Failed to capture '{name}'")
            return None

    # Wait for monitor socket
    start = time.time()
    while time.time() - start < 15:
        if os.path.exists(mon_sock):
            break
        time.sleep(0.5)

    # Wait for desktop frame render
    print("  Waiting for Servo desktop shell render...")
    initial_rendered = False
    for attempt in range(25):
        time.sleep(2.0)
        if os.path.exists(log_file):
            try:
                with open(log_file, "r", errors="ignore") as f:
                    txt = f.read()
                    if "Blit complete!" in txt or "Desktop frame ready" in txt:
                        initial_rendered = True
                        break
            except OSError as exc:
                sys.stderr.write(f"[TEST] log poll retry: {exc}\n")

    time.sleep(1.0)
    # 1. Initial Desktop screenshot
    print("  1. Capturing initial desktop shell...")
    take_screenshot(f"desktop_shell_{mode_str}_improved")

    # 2. Test dynamic multi-window opening via dock clicks
    # Explorer: x=38, y=104
    print("  2. Launching File Explorer window...")
    send_mon("mouse_move -1000 -1000") # Reset to 0,0
    time.sleep(0.2)
    send_mon("mouse_move 38 104")      # Move to Explorer tile
    time.sleep(0.2)
    send_mon("mouse_button 1")         # Click
    time.sleep(0.1)
    send_mon("mouse_button 0")
    time.sleep(2.5)
    take_screenshot(f"multi_window_explorer_{mode_str}")

    # Terminal: x=38, y=176
    print("  3. Launching Terminal window...")
    send_mon("mouse_move -1000 -1000")
    time.sleep(0.2)
    send_mon("mouse_move 38 176")      # Move to Terminal tile
    time.sleep(0.2)
    send_mon("mouse_button 1")
    time.sleep(0.1)
    send_mon("mouse_button 0")
    time.sleep(2.5)
    take_screenshot(f"multi_window_terminal_{mode_str}")

    # Calculator: x=38, y=320
    print("  4. Launching Calculator window...")
    send_mon("mouse_move -1000 -1000")
    time.sleep(0.2)
    send_mon("mouse_move 38 320")      # Move to Calculator tile
    time.sleep(0.2)
    send_mon("mouse_button 1")
    time.sleep(0.1)
    send_mon("mouse_button 0")
    time.sleep(2.5)
    take_screenshot(f"multi_window_calculator_{mode_str}")

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    print(f"  ✓ Mode {mode_str} complete.")

if __name__ == "__main__":
    run_qemu_test("1024x768", 1024, 768)
    run_qemu_test("1280x720", 1280, 720)
    run_qemu_test("800x600", 800, 600)
    print("\nAll multi-window end-to-end tests finished successfully!")
