"""
QEMU Hardware Virtualization Controller & Monitor Client
=========================================================
Manages QEMU child processes, HMP monitor sockets, serial log capture,
crash auditing, and hardware screendump frame extraction.
"""
import sys
sys.dont_write_bytecode = True

import errno
import os
import socket
import subprocess
import time
from typing import List, Optional, Tuple
from PIL import Image

CRASH_SIGNATURES = [
    "KERNEL PANIC",
    "Triple Fault",
    "Page Fault at",
    "EXCEPTION 14",
    "Double Fault",
    "abort() called",
    "assertion failed:",
    "fatal runtime error",
    "Segmentation fault",
    "Out of Memory",
    "MMAP_ARENA exhausted",
    "rust_alloc_error_handler",
    "TCB table exhausted",
    "Unresolved symbol",
    "Undefined reference",
]

class CrashAuditor:
    """Audits serial logs and console streams for kernel panics and crash signatures."""

    @classmethod
    def audit_text(cls, log_text: str) -> List[str]:
        found = []
        for sig in CRASH_SIGNATURES:
            if sig.lower() in log_text.lower():
                found.append(sig)
        return found

    @classmethod
    def audit_file(cls, log_path: str) -> List[str]:
        if not os.path.exists(log_path):
            return []
        try:
            with open(log_path, "r", errors="ignore") as f:
                content = f.read()
                return cls.audit_text(content)
        except Exception as e:
            return [f"Log read error: {e}"]


class QemuMonitorClient:
    """Client for QEMU Human Monitor Protocol (HMP) via UNIX domain socket."""

    def __init__(self, socket_path: str):
        self.socket_path = socket_path

    def send_command(self, cmd: str, delay: float = 0.05) -> str:
        """Sends an HMP command over a dedicated connection."""
        response = ""
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect(self.socket_path)
            sock.sendall((cmd.strip() + "\n").encode("utf-8"))
            time.sleep(delay)
            try:
                data = sock.recv(4096)
                response = data.decode("utf-8", errors="ignore")
            except socket.timeout as exc:
                _ = exc
                response = ""
            sock.close()
        except Exception as e:
            response = f"ERROR: {e}"
        return response

    def cmd(self, command: str, pace: float = 0.05) -> bool:
        res = self.send_command(command, delay=pace)
        return not res.startswith("ERROR:")

    def screendump(self, ppm_path: str, pace: float = 0.1) -> bool:
        if os.path.exists(ppm_path):
            try:
                os.remove(ppm_path)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    sys.stderr.write(f"[QEMU] screendump cleanup note ({ppm_path}): {exc}\n")
        self.send_command(f"screendump {ppm_path}", delay=pace)
        start_t = time.time()
        while time.time() - start_t < 4.0:
            if os.path.exists(ppm_path) and os.path.getsize(ppm_path) > 100000:
                return True
            time.sleep(0.1)
        return os.path.exists(ppm_path)

    def sendkey(self, key_code: str, pace: float = 0.04) -> bool:
        return self.cmd(f"sendkey {key_code}", pace=pace)

    def mouse_move(self, dx: int, dy: int, pace: float = 0.04) -> bool:
        return self.cmd(f"mouse_move {dx} {dy}", pace=pace)

    def mouse_button(self, button_mask: int, pace: float = 0.04) -> bool:
        return self.cmd(f"mouse_button {button_mask}", pace=pace)

    def close(self) -> None:
        pass


class QemuSession:
    """High-level supervisor for launching, controlling, and stopping QEMU instances."""

    def __init__(
        self,
        project_root: str,
        kernel_path: Optional[str] = None,
        disk_path: Optional[str] = None,
        output_dir: str = "/tmp/ui_test_artifacts",
    ):
        self.project_root = project_root
        self.kernel_path = kernel_path or os.path.join(project_root, "boot", "kernel_servo_mb32.elf")
        self.disk_path = disk_path or os.path.join(project_root, "boot", "disk.img")
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

        self.pid = os.getpid()
        self.unique_id = f"{self.pid}_{int(time.time() * 1000) % 1000000}"
        self.sock_path = f"/tmp/qemu_ui_{self.unique_id}.sock"
        self.log_path = f"/tmp/qemu_ui_{self.unique_id}.log"

        self.proc: Optional[subprocess.Popen] = None
        self.log_file_obj = None
        self.mon: Optional[QemuMonitorClient] = None

    def start(self, extra_args: Optional[List[str]] = None) -> bool:
        """Spawns QEMU with full device setup."""
        # Clean up stale paths
        for p in [self.sock_path, self.log_path]:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError as exc:
                    if exc.errno != errno.ENOENT:
                        sys.stderr.write(f"[QEMU] stale path cleanup note ({p}): {exc}\n")

        cmd = [
            "stdbuf", "-oL", "-eL",
            "qemu-system-x86_64",
            "-machine", "accel=kvm:tcg",  # try KVM, fall back to TCG
            "-kernel", self.kernel_path,
            "-device", "VGA,vgamem_mb=16",
            "-serial", f"file:{self.log_path}",
            "-m", "8192",
            "-cpu", "Haswell",
            "-no-reboot",
            "-display", "none",
            "-usb", "-device", "usb-mouse",
            "-monitor", f"unix:{self.sock_path},server,nowait",
            "-drive", f"file={self.disk_path},format=raw,if=ide,snapshot=on",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        ]
        if extra_args:
            cmd.extend(extra_args)

        self.proc = subprocess.Popen(
            cmd,
            cwd=self.project_root,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        self.mon = QemuMonitorClient(self.sock_path)
        # Wait for socket to become available
        sock_ready = False
        for _ in range(60):
            if os.path.exists(self.sock_path):
                sock_ready = True
                break
            time.sleep(0.2)

        if not sock_ready:
            self.stop()
            return False

        return True

    def wait_for_marker(self, marker: str, timeout: float = 30.0) -> bool:
        """Polls serial log until a specific string marker appears."""
        start_time = time.time()
        while time.time() - start_time < timeout:
            if os.path.exists(self.log_path):
                try:
                    with open(self.log_path, "r", errors="ignore") as f:
                        if marker in f.read():
                            return True
                except OSError as exc:
                    sys.stderr.write(f"[QEMU] serial log read retry: {exc}\n")
            time.sleep(0.5)
        return False

    def capture_frame(self, name: str = "frame") -> Optional[Image.Image]:
        """Captures a screenshot, converts PPM to PNG, and returns PIL Image."""
        if not self.mon:
            return None
        ppm_path = os.path.join(self.output_dir, f"{name}.ppm")
        png_path = os.path.join(self.output_dir, f"{name}.png")

        if not self.mon.screendump(ppm_path, pace=0.1):
            return None

        if not os.path.exists(ppm_path):
            return None

        try:
            img = Image.open(ppm_path).convert("RGB")
            img.save(png_path)
            return img
        except Exception:
            return None

    def audit_crashes(self) -> List[str]:
        """Audits serial output for crash signatures."""
        return CrashAuditor.audit_file(self.log_path)

    def stop(self) -> None:
        """Safely terminates QEMU process and monitor connection."""
        if self.mon:
            try:
                self.mon.cmd("quit", pace=0.05)
            except OSError as exc:
                sys.stderr.write(f"[QEMU] monitor quit note: {exc}\n")
            self.mon = None

        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2.0)
            except (subprocess.SubprocessError, OSError):
                try:
                    self.proc.kill()
                except OSError as exc:
                    sys.stderr.write(f"[QEMU] process kill note: {exc}\n")
            self.proc = None
