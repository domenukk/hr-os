#!/usr/bin/env python3
import os
import sys
sys.dont_write_bytecode = True
import time
import socket
import subprocess

def send_qemu_cmd(sock_path, cmd):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    # Receive banner
    s.settimeout(2.0)
    try:
        s.recv(1024)
    except OSError as exc:
        sys.stderr.write(f"[MON] initial recv note: {exc}\n")
    s.sendall((cmd + "\n").encode())
    time.sleep(0.5)
    resp = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
            if b"(qemu)" in chunk:
                break
    except OSError as exc:
        sys.stderr.write(f"[MON] prompt recv note: {exc}\n")
    s.close()
    return resp.decode(errors="ignore")

def ppm_to_png(ppm_path, png_path):
    # Convert PPM to PNG using Python Pillow or imagemagick/ffmpeg
    try:
        from PIL import Image
        img = Image.open(ppm_path)
        img.save(png_path)
        return True
    except Exception as e:
        res = subprocess.run(["convert", ppm_path, png_path], capture_output=True)
        return res.returncode == 0

if __name__ == "__main__":
    print("Helper script ready")

