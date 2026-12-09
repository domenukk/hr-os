#!/usr/bin/env python3
import os
import sys
sys.dont_write_bytecode = True
import time
import socket
import subprocess
from PIL import Image

PAGES = [
    ("desktop", "about:desktop", "1024x768"),
    ("dashboard", "page=dashboard", "1024x768"),
    ("acid2", "page=acid2", "1024x768"),
    ("async", "page=async", "1024x768"),
    ("form", "page=form", "1024x768"),
    ("anim", "page=anim", "1024x768"),
    ("scroll", "page=scroll", "1024x768"),
    ("search", "page=search", "1024x768"),
    ("symbols", "page=symbols", "1024x768"),
    ("timers", "page=timers", "1024x768"),
]

def test_page(page_name, page_arg, res_str="1024x768", timeout_sec=60):
    cmdline_arg = f"{res_str} {page_arg}"
    log_file = f"/tmp/qemu_page_{page_name}.log"
    ppm_file = f"/tmp/qemu_page_{page_name}.ppm"
    png_file = f"/tmp/qemu_page_{page_name}.png"
    mon_sock = f"/tmp/qemu_mon_{page_name}.sock"

    for f in [log_file, ppm_file, png_file, mon_sock]:
        if os.path.exists(f):
            try:
                os.remove(f)
            except OSError as exc:
                sys.stderr.write(f"[TEST] cleanup note ({f}): {exc}\n")

    cmd = [
        "qemu-system-x86_64",
        "-kernel", "boot/kernel_servo_mb32.elf",
        "-append", cmdline_arg,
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
    print(f"  Testing Webpage: {page_name} ({page_arg}) at {res_str}")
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
            print(f"Sent screendump to monitor for {page_name}")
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
        print(f"✗ PPM file missing or empty for {page_name}")
        return False, None, None

def main():
    results = {}
    for page_name, page_arg, res_str in PAGES:
        ok, png, size = test_page(page_name, page_arg, res_str)
        results[page_name] = (ok, png, size)
    
    print("\n\n================ Summary of Webpage Tests ================")
    all_ok = True
    for page_name, (ok, png, size) in results.items():
        status = f"PASS ({size[0]}x{size[1]})" if ok else "FAIL"
        if not ok:
            all_ok = False
        print(f"  {page_name:14s} : {status}")
    
    return 0 if all_ok else 1

if __name__ == "__main__":
    sys.exit(main())
