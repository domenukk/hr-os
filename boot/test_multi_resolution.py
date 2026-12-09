#!/usr/bin/env python3
import os
import sys
sys.dont_write_bytecode = True
import time
import socket
import subprocess
from PIL import Image

RESOLUTIONS = [
    ("800x600", 800, 600),
    ("1024x768", 1024, 768),
    ("1280x720", 1280, 720),
    ("1280x1024", 1280, 1024),
    ("1920x1080", 1920, 1080),
]

def test_resolution(mode_str, target_w, target_h, timeout_sec=140):
    log_file = f"/tmp/qemu_res_{mode_str}.log"
    ppm_file = f"/tmp/qemu_res_{mode_str}.ppm"
    png_file = f"/tmp/qemu_res_{mode_str}.png"
    mon_sock = f"/tmp/qemu_mon_{mode_str}.sock"

    for f in [log_file, ppm_file, png_file, mon_sock]:
        if os.path.exists(f):
            try:
                os.remove(f)
            except OSError as exc:
                sys.stderr.write(f"[TEST] cleanup note ({f}): {exc}\n")

    cmd = [
        "qemu-system-x86_64",
        "-kernel", "boot/kernel_servo_mb32.elf",
        "-append", mode_str,
        "-device", "VGA,vgamem_mb=16",
        "-serial", "stdio",
        "-m", "8192",
        "-cpu", "Haswell",
        "-no-reboot",
        "-display", "none",
        "-usb", "-device", "usb-mouse",
        "-monitor", f"unix:{mon_sock},server,nowait",
        "-drive", "file=boot/disk.img,format=raw,if=ide,snapshot=on"
    ]

    print(f"\n=======================================================")
    print(f"  Testing Resolution: {mode_str} ({target_w}x{target_h})")
    print(f"=======================================================")
    with open(log_file, "w") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)

    start_time = time.time()
    rendered = False
    while time.time() - start_time < timeout_sec:
        if proc.poll() is not None:
            print(f"QEMU exited early with code {proc.returncode}")
            break
        if os.path.exists(log_file):
            with open(log_file, "r", errors="ignore") as f:
                content = f.read()
                if "Blit complete!" in content or "Desktop frame ready" in content:
                    print(f"Render detected after {time.time() - start_time:.1f}s!")
                    rendered = True
                    time.sleep(2)
                    break
        time.sleep(1)

    if os.path.exists(mon_sock):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(mon_sock)
            time.sleep(0.5)
            s.recv(4096)
            s.sendall(f"screendump {ppm_file}\n".encode())
            time.sleep(1.0)
            s.close()
            print(f"Sent screendump to monitor for {mode_str}")
        except Exception as e:
            print("Error triggering screendump:", e)

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()

    if os.path.exists(ppm_file) and os.path.getsize(ppm_file) > 0:
        try:
            img = Image.open(ppm_file)
            img.save(png_file)
            print(f"✓ Saved {png_file} - Captured Dimensions: {img.size[0]}x{img.size[1]}")
            return True, png_file, img.size
        except Exception as e:
            print("Error converting PPM to PNG:", e)
            return False, None, None
    else:
        print(f"✗ PPM file missing or empty for {mode_str}")
        return False, None, None

def main():
    results = {}
    for mode_str, w, h in RESOLUTIONS:
        ok, png, size = test_resolution(mode_str, w, h)
        results[mode_str] = (ok, png, size)
    
    print("\n\n================ Summary of Resolutions ================")
    all_ok = True
    for mode_str, (ok, png, size) in results.items():
        status = f"PASS ({size[0]}x{size[1]})" if ok else "FAIL"
        if not ok:
            all_ok = False
        print(f"  {mode_str:12s} : {status}")
    
    return 0 if all_ok else 1

if __name__ == "__main__":
    sys.exit(main())
