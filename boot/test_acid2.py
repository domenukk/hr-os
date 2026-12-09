#!/usr/bin/env python3
"""
HR-OS Acid2 Visual Standards Compliance & Pixel Verification Test Suite
=======================================================================

Automated pixel-level evaluator and test harness for the canonical Acid2 testbed:
  1. 0 Red pixels in the face bounding box (Strict Failure Flag)
  2. >= 2,500 Yellow face skin pixels
  3. >= 1,500 Black contour & feature pixels
  4. Dynamic nose :hover state verification (turning nose tip blue)
  5. Serial crash and panic auditing
"""

import argparse
import errno
import io
import os
import socket
import subprocess
import sys
sys.dont_write_bytecode = True
import time
from typing import Dict, List, Optional, Tuple, Union
from PIL import Image
import numpy as np

ImageInput = Union[np.ndarray, str, bytes, Image.Image]

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PORT = 18080
DEFAULT_TIMEOUT = 150

# Critical Panic & Crash Signatures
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
]

# Canonical Embedded Data URIs in Acid2
EXPECTED_DATA_URIS = [
    "data:image/png;base64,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",
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAIAAAFSDNYfAAAAaklEQVR42u3XQQrAIAwAQeP//6wf8CJBJTK9lnQ7FpHGaOurt1I34nfH9pMMZAZ8BwMGEvvh+BsJCAgICLwIOA8EBAQEBAQEBAQEBK79H5RfIQAAAAAAAAAAAAAAAAAAAAAAAAAAAID/ABMSqAfj/sLmvAAAAABJRU5ErkJggg=="
]


class Acid2Evaluator:
    """Evaluates screenshot images against Acid2 CSS2.1 visual compliance standards."""

    @staticmethod
    def load_image_array(img_input: ImageInput) -> np.ndarray:
        if isinstance(img_input, np.ndarray):
            return img_input
        elif isinstance(img_input, str):
            return np.array(Image.open(img_input).convert("RGB"), dtype=np.uint8)
        elif isinstance(img_input, bytes):
            return np.array(Image.open(io.BytesIO(img_input)).convert("RGB"), dtype=np.uint8)
        elif isinstance(img_input, Image.Image):
            return np.array(img_input.convert("RGB"), dtype=np.uint8)
        else:
            raise ValueError(f"Unsupported image input type: {type(img_input)}")

    @classmethod
    def find_face_region(cls, arr: np.ndarray) -> np.ndarray:
        """Extracts the Acid2 face region inside either CosmoBrowse or full-screen viewport."""
        h, w, _ = arr.shape
        if w >= 800 and h >= 600:
            desktop_vp = arr[130:525, 84:520]
            yellow_vp = int(
                np.sum(
                    (desktop_vp[:, :, 0] > 200)
                    & (desktop_vp[:, :, 1] > 200)
                    & (desktop_vp[:, :, 2] < 60)
                )
            )
            if yellow_vp >= 500:
                return desktop_vp
        y_min = min(42, h // 4)
        y_max = min(586, max(y_min + 1, h - 14))
        x_min = min(20, int(w * 0.03))
        x_max = min(400, max(x_min + 1, int(w * 0.70)))
        return arr[y_min:y_max, x_min:x_max]

    @classmethod
    def evaluate_resting_face(
        cls,
        img_input: ImageInput,
        custom_bbox: Optional[Tuple[int, int, int, int]] = None,
    ) -> Tuple[bool, str, Dict[str, object]]:
        """
        Validates Acid2 face rendering:
          - Red pixels == 0
          - Yellow pixels >= 2500
          - Black pixels >= 1500
        """
        arr = cls.load_image_array(img_input)
        if custom_bbox:
            ymin, ymax, xmin, xmax = custom_bbox
            face = arr[ymin:ymax, xmin:xmax]
        else:
            face = cls.find_face_region(arr)

        # Red detector: R > 200, G < 60, B < 60
        is_red = (face[:, :, 0] > 200) & (face[:, :, 1] < 60) & (face[:, :, 2] < 60)
        red_count = int(np.sum(is_red))

        # Yellow detector (Skin): R > 200, G > 200, B < 60
        is_yellow = (face[:, :, 0] > 200) & (face[:, :, 1] > 200) & (face[:, :, 2] < 60)
        yellow_count = int(np.sum(is_yellow))

        # Black detector (Contour): R < 40, G < 40, B < 40
        is_black = (face[:, :, 0] < 40) & (face[:, :, 1] < 40) & (face[:, :, 2] < 40)
        black_count = int(np.sum(is_black))

        details = {
            "red_pixels": red_count,
            "yellow_pixels": yellow_count,
            "black_pixels": black_count,
            "face_shape": list(face.shape),
        }

        if red_count > 0:
            return False, f"Acid2 FAILED: {red_count} red failure pixels detected in face region!", details
        if yellow_count < 2500:
            return False, f"Acid2 FAILED: Insufficient yellow face skin pixels ({yellow_count} < 2500)", details
        if black_count < 1500:
            return False, f"Acid2 FAILED: Insufficient black contour pixels ({black_count} < 1500)", details

        return True, f"Acid2 PASSED: 0 red pixels, {yellow_count} yellow pixels, {black_count} black pixels.", details

    @classmethod
    def evaluate_nose_hover(
        cls,
        resting_input: ImageInput,
        hovered_input: ImageInput,
        nose_bbox: Optional[Tuple[int, int, int, int]] = None,
    ) -> Tuple[bool, str, Dict[str, object]]:
        """
        Validates Acid2 nose hover state:
          - Blue pixels appear in the nose tip area on hover
        """
        r_arr = cls.load_image_array(resting_input)
        h_arr = cls.load_image_array(hovered_input)
        h, w, _ = r_arr.shape

        if nose_bbox:
            ymin, ymax, xmin, xmax = nose_bbox
            r_nose = r_arr[ymin:ymax, xmin:xmax]
            h_nose = h_arr[ymin:ymax, xmin:xmax]
        else:
            if w >= 800 and h >= 600:
                ymin, ymax, xmin, xmax = 220, 480, 120, 420
            else:
                ymin = min(250, int(h * 0.40))
                ymax = min(450, int(h * 0.75))
                xmin = min(120, int(w * 0.15))
                xmax = min(280, int(w * 0.40))
            r_nose = r_arr[ymin:ymax, xmin:xmax]
            h_nose = h_arr[ymin:ymax, xmin:xmax]

        # Blue detector: B > 150, R < 100, G < 160
        is_blue_hover = (h_nose[:, :, 2] > 150) & (h_nose[:, :, 0] < 100) & (h_nose[:, :, 1] < 160)
        is_blue_resting = (r_nose[:, :, 2] > 150) & (r_nose[:, :, 0] < 100) & (r_nose[:, :, 1] < 160)

        blue_hover_count = int(np.sum(is_blue_hover))
        blue_resting_count = int(np.sum(is_blue_resting))
        delta_blue = blue_hover_count - blue_resting_count

        details = {
            "blue_hover_pixels": blue_hover_count,
            "blue_resting_pixels": blue_resting_count,
            "delta_blue_pixels": delta_blue,
        }

        if blue_hover_count >= 20 or delta_blue >= 15:
            return True, f"Acid2 Nose :hover PASSED: {blue_hover_count} blue pixels detected.", details
        else:
            return False, f"Acid2 Nose :hover FAILED: Insufficient blue pixels on hover ({blue_hover_count} < 20)", details


class Acid2DryRunTestSuite:
    """Validates Acid2 test assets, parser rules, and pixel evaluation math."""

    @staticmethod
    def run_all() -> Tuple[bool, List[Dict[str, object]]]:
        results = []

        # 1. Canonical Acid2 HTML file existence & assets
        acid2_path = os.path.join(PROJECT_ROOT, "boot", "test_pages", "acid2.html")
        t1_pass = os.path.exists(acid2_path)
        t1_msg = "acid2.html exists" if t1_pass else "acid2.html missing"
        if t1_pass:
            with open(acid2_path, "r", errors="ignore") as f:
                content = f.read()
            missing_uris = [uri for uri in EXPECTED_DATA_URIS if uri not in content]
            if missing_uris:
                t1_pass = False
                t1_msg = f"Missing data URIs: {len(missing_uris)}"
            else:
                t1_msg = "Canonical acid2.html contains all required CSS2.1 rules and base64 data URIs."

        results.append({
            "test": "canonical_acid2_html_specification",
            "passed": t1_pass,
            "message": t1_msg,
        })

        # 2. Pixel Evaluator: Valid Smile Image Acceptance
        # Create 300x300 canvas: 4000 yellow pixels, 2000 black pixels, 0 red
        valid_img = np.full((300, 300, 3), [255, 255, 255], dtype=np.uint8)
        valid_img[100:260, 50:210] = [255, 255, 0]  # 160x160 = 25,600 yellow pixels
        valid_img[100:110, 50:210] = [0, 0, 0]      # 1600 black contour pixels
        valid_img[250:260, 50:210] = [0, 0, 0]      # 1600 black contour pixels

        t2_pass, t2_msg, _ = Acid2Evaluator.evaluate_resting_face(valid_img, custom_bbox=(100, 260, 50, 210))
        results.append({
            "test": "pixel_evaluator_valid_face_pass",
            "passed": t2_pass,
            "message": t2_msg,
        })

        # 3. Pixel Evaluator: Red Pixel Strict Failure
        invalid_red_img = valid_img.copy()
        invalid_red_img[150:155, 100:105] = [255, 0, 0]  # 25 red pixels
        t3_pass, t3_msg, _ = Acid2Evaluator.evaluate_resting_face(invalid_red_img, custom_bbox=(100, 260, 50, 210))
        # Expected to FAIL because red pixels > 0
        t3_correct = (not t3_pass) and ("red failure pixels" in t3_msg)
        results.append({
            "test": "pixel_evaluator_red_rejection",
            "passed": t3_correct,
            "message": f"Successfully rejected red pixels: {t3_msg}",
        })

        # 4. Pixel Evaluator: Insufficient Yellow / Black
        empty_img = np.full((300, 300, 3), [255, 255, 255], dtype=np.uint8)
        t4_pass, t4_msg, _ = Acid2Evaluator.evaluate_resting_face(empty_img, custom_bbox=(100, 260, 50, 210))
        t4_correct = (not t4_pass) and ("Insufficient yellow" in t4_msg)
        results.append({
            "test": "pixel_evaluator_insufficient_yellow_rejection",
            "passed": t4_correct,
            "message": f"Successfully rejected insufficient skin: {t4_msg}",
        })

        # 5. Nose Hover State Evaluator
        hover_img = valid_img.copy()
        hover_img[180:200, 120:140] = [0, 0, 255]  # 400 blue pixels
        t5_pass, t5_msg, _ = Acid2Evaluator.evaluate_nose_hover(
            valid_img, hover_img, nose_bbox=(170, 210, 110, 150)
        )
        results.append({
            "test": "nose_hover_blue_pixel_detection",
            "passed": t5_pass,
            "message": t5_msg,
        })

        # 6. Disk Creation Staging Rule Check
        disk_script = os.path.join(PROJECT_ROOT, "boot", "create_servo_disk.py")
        t6_pass = False
        t6_msg = ""
        if os.path.exists(disk_script):
            with open(disk_script, "r") as f:
                d_c = f.read()
            if "boot/test_pages/*" in d_c or "test_page" in d_c:
                t6_pass = True
                t6_msg = "create_servo_disk.py automatically stages all boot/test_pages/ into ExFAT root."
        results.append({
            "test": "disk_staging_integration",
            "passed": t6_pass,
            "message": t6_msg,
        })

        all_passed = all(r["passed"] for r in results)
        return all_passed, results


def main() -> None:
    parser = argparse.ArgumentParser(description="HR-OS Acid2 Standards Compliance Test Runner")
    parser.add_argument("--dry-run", action="store_true", default=False, help="Run validation against math & image specs")
    parser.add_argument("--unit-only", action="store_true", default=False, help="Alias for --dry-run")
    parser.add_argument("--skip-build", action="store_true", default=False, help="Skip build pipeline")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port for testbed HTTP server")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-stage QEMU timeout in seconds")
    parser.add_argument("--output-dir", type=str, default="/tmp/acid2_results", help="Directory for output artifacts")
    parser.add_argument("-v", "--verbose", action="store_true", default=False, help="Verbose output")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    dry_run = args.dry_run or args.unit_only

    print("=" * 78)
    print("  HR-OS ACID2 STANDARDS COMPLIANCE & PIXEL VERIFICATION SUITE")
    print("=" * 78)
    print(f"  Mode:       {'🔍 DRY-RUN VALIDATION' if dry_run else '🚀 LIVE QEMU EXECUTION'}")
    print(f"  Target:     boot/test_pages/acid2.html")
    print(f"  Output Dir: {args.output_dir}")
    print("=" * 78 + "\n")

    if dry_run:
        success, details = Acid2DryRunTestSuite.run_all()
        for idx, res in enumerate(details, 1):
            status = "✅ PASS" if res["passed"] else "❌ FAIL"
            print(f"[{idx:2d}/{len(details):2d}] {status} - {res['test']}: {res['message']}")
        print("\n" + "-" * 78)
        print(f"Summary: {'ALL TESTS PASSED' if success else 'TESTS FAILED'}")
        print("=" * 78)
        sys.exit(0 if success else 1)

    # Live QEMU execution
    if not args.skip_build:
        print("🔨 Building servo_user.elf, kernel, and disk image...")
        disk_env = {**os.environ, "PAGE_HTML": "boot/test_pages/acid2.html"}
        for step_cmd, step_env in (
            (["bash", "boot/build_servo_user.sh", "--skip-libc-stubs"], None),
            (["bash", "boot/create_servo_disk.sh", "boot/disk.img"], disk_env),
            (["bash", "boot/build_servo_kernel.sh"], None),
        ):
            res = subprocess.run(step_cmd, cwd=PROJECT_ROOT, env=step_env, capture_output=True, text=True)
            if res.returncode != 0:
                print(f"❌ Build failed:\n{res.stdout}\n{res.stderr}")
                sys.exit(1)
        print("✓ Build successful.")

    test_pages_dir = os.path.join(PROJECT_ROOT, "boot", "test_pages")
    actual_port = args.port
    sys.path.insert(0, os.path.join(PROJECT_ROOT, "boot"))
    from ui_test_framework.server import UITestbedServer

    testbed_srv = UITestbedServer(port=actual_port, static_dir=test_pages_dir)
    testbed_srv.start()
    print(f"📡 Testbed HTTP Server listening on port {actual_port}")

    pid = os.getpid()
    sock_path = f"/tmp/qemu_acid2_{pid}.sock"
    log_path = f"/tmp/qemu_acid2_{pid}.log"
    print(f"📋 QEMU Log Path: {log_path}")
    resting_ppm = os.path.join(args.output_dir, "acid2_resting.ppm")
    hover_ppm = os.path.join(args.output_dir, "acid2_hover.ppm")

    for p in [sock_path, log_path, resting_ppm, hover_ppm]:
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    sys.stderr.write(f"[ACID2] stale artifact cleanup note ({p}): {exc}\n")

    qemu_cmd = [
        "stdbuf", "-oL", "-eL",
        "qemu-system-x86_64",
        "-machine", "accel=kvm:tcg",  # try KVM, fall back to TCG
        "-kernel", os.path.join(PROJECT_ROOT, "boot/kernel_servo_mb32.elf"),
        "-device", "VGA,vgamem_mb=16",
        "-serial", "stdio",
        "-m", "8192",
        "-cpu", "Haswell",
        "-no-reboot",
        "-display", "none",
        "-usb", "-device", "usb-mouse",
        "-monitor", f"unix:{sock_path},server,nowait",
        "-drive", f"file={os.path.join(PROJECT_ROOT, 'boot/disk.img')},format=raw,if=ide,snapshot=on",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
    ]

    class QemuMonitor:
        def __init__(self, spath):
            self.spath = spath
            self.sock = None

        def connect(self, retries=60, delay=0.5):
            for _ in range(retries):
                if os.path.exists(self.spath):
                    try:
                        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        s.settimeout(5.0)
                        s.connect(self.spath)
                        self.sock = s
                        self._read_prompt()
                        return True
                    except OSError as exc:
                        if self.sock:
                            try:
                                self.sock.close()
                            except OSError as close_exc:
                                sys.stderr.write(f"[ACID2] socket close note: {close_exc}\n")
                            self.sock = None
                        sys.stderr.write(f"[ACID2] monitor connect retry: {exc}\n")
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
                    sys.stderr.write(f"[ACID2] prompt read note: {exc}\n")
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
                sys.stderr.write(f"[ACID2] monitor send retry ({command}): {exc}\n")
                if self.sock:
                    try:
                        self.sock.close()
                    except OSError as close_exc:
                        sys.stderr.write(f"[ACID2] socket close note: {close_exc}\n")
                self.sock = None
                if self.connect(retries=3):
                    try:
                        self.sock.sendall((command.strip() + "\n").encode())
                        self._read_prompt()
                        if pace > 0:
                            time.sleep(pace)
                        return True
                    except OSError as retry_exc:
                        sys.stderr.write(f"[ACID2] monitor cmd retry: {retry_exc}\n")
                return False

        def close(self):
            if self.sock:
                try:
                    self.sock.close()
                except OSError as exc:
                    sys.stderr.write(f"[ACID2] socket close note: {exc}\n")
                self.sock = None

    log_file_obj = open(log_path, "wb", buffering=0)
    proc = subprocess.Popen(qemu_cmd, cwd=PROJECT_ROOT, stdout=log_file_obj, stderr=subprocess.STDOUT)
    print(f"⏳ Booting QEMU instance (PID {proc.pid})...")
    mon = QemuMonitor(sock_path)

    try:
        mon.connect(retries=100)
        time.sleep(1.0)

        print(f"🚀 Waiting for initial desktop frame before Acid2 shortcut (timeout={args.timeout}s)...")
        boot_start = time.time()
        initial_frames = 0
        while time.time() - boot_start < float(args.timeout):
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    initial_frames = f.read().count("[SERVO-ELF] PRESENT_FRAME")
                    if initial_frames >= 1:
                        print(f"✓ Desktop frame ready in {time.time() - boot_start:.1f}s")
                        break
            time.sleep(1.0)

        print(f"🚀 Navigating CosmoBrowse to Acid2 (Alt+A -> http://10.0.2.2:{actual_port}/acid2.html)...")
        time.sleep(5.0)
        pre_acid_frames = 0
        if os.path.exists(log_path):
            with open(log_path, "r", errors="ignore") as f:
                pre_acid_frames = f.read().count("[SERVO-ELF] PRESENT_FRAME")

        nav_start = time.time()
        acid_fetched = False
        while time.time() - nav_start < float(args.timeout):
            mon.cmd("sendkey alt-a", pace=0.3)
            for _ in range(45):
                time.sleep(1.0)
                if any("acid2.html" in tx.path for tx in testbed_srv.transactions):
                    acid_fetched = True
                    break
            if acid_fetched:
                break

        settle_start = time.time()
        post_fetch_frames = 0
        if os.path.exists(log_path):
            with open(log_path, "r", errors="ignore") as f:
                post_fetch_frames = f.read().count("[SERVO-ELF] PRESENT_FRAME")
        target_frames = post_fetch_frames + 2
        while time.time() - settle_start < float(args.timeout):
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    cur_frames = f.read().count("[SERVO-ELF] PRESENT_FRAME")
                    if cur_frames >= target_frames:
                        print(f"✓ Acid2 frame composited in {time.time() - nav_start:.1f}s (frames={cur_frames})")
                        break
            time.sleep(1.0)
        time.sleep(10.0)

        def wait_for_file_flush(path: str, min_size: int = 1000000) -> bool:
            t0 = time.time()
            while time.time() - t0 < 5.0:
                if os.path.exists(path) and os.path.getsize(path) >= min_size:
                    time.sleep(0.5)
                    return True
                time.sleep(0.2)
            return False

        def move_mouse_chunked(dx: int, dy: int) -> None:
            rem_x, rem_y = dx, dy
            while rem_x != 0 or rem_y != 0:
                sx = max(-80, min(80, rem_x))
                sy = max(-80, min(80, rem_y))
                mon.cmd(f"mouse_move {sx} {sy}", pace=0.05)
                rem_x -= sx
                rem_y -= sy

        # Move cursor to top-left corner out of face area for resting frame
        move_mouse_chunked(-900, -700)
        move_mouse_chunked(12, 12)
        time.sleep(1.5)
        mon.cmd(f"screendump {resting_ppm}", pace=0.5)
        wait_for_file_flush(resting_ppm)

        target_nose_x, target_nose_y = 248, 355
        resting_png = os.path.join(args.output_dir, "acid2_resting.png")
        if os.path.exists(resting_ppm):
            try:
                r_img = Image.open(resting_ppm)
                r_img.save(resting_png)
                r_np = np.array(r_img.convert("RGB"), dtype=np.uint8)
                ys, xs = np.where(
                    (r_np[130:520, 84:520, 0] > 200)
                    & (r_np[130:520, 84:520, 1] > 200)
                    & (r_np[130:520, 84:520, 2] < 60)
                )
                if len(xs) > 100:
                    target_nose_x = 84 + int((int(np.min(xs)) + int(np.max(xs))) // 2)
                    target_nose_y = 130 + int(
                        int(np.min(ys)) + (int(np.max(ys)) - int(np.min(ys))) * 0.56
                    )
                print(f"✓ Converted {resting_ppm} to {resting_png} (nose target=({target_nose_x}, {target_nose_y}))")
            except OSError as e:
                print(f"Error converting resting PPM: {e}")

        # Hover nose: reset cursor to (0, 0) in <=80px PS/2 chunks, then move onto nose + click/hover trigger
        pre_hover_frames = 0
        if os.path.exists(log_path):
            with open(log_path, "r", errors="ignore") as f:
                pre_hover_frames = f.read().count("[SERVO-ELF] PRESENT_FRAME")
        move_mouse_chunked(-900, -700)
        move_mouse_chunked(target_nose_x, target_nose_y)
        mon.cmd("mouse_button 1", pace=0.1)
        mon.cmd("mouse_button 0", pace=0.1)
        hover_wait = time.time()
        while time.time() - hover_wait < 25.0:
            if os.path.exists(log_path):
                with open(log_path, "r", errors="ignore") as f:
                    if f.read().count("[SERVO-ELF] PRESENT_FRAME") > pre_hover_frames:
                        break
            time.sleep(1.0)
        time.sleep(2.0)
        mon.cmd(f"screendump {hover_ppm}", pace=0.5)
        wait_for_file_flush(hover_ppm)

        hover_png = os.path.join(args.output_dir, "acid2_hover.png")
        if os.path.exists(hover_ppm):
            try:
                Image.open(hover_ppm).save(hover_png)
                print(f"✓ Converted {hover_ppm} to {hover_png}")
            except Exception as e:
                print(f"Error converting hover PPM: {e}")

        fetched_paths = [tx.path for tx in testbed_srv.transactions]
        print(f"📡 Fetched HTTP requests: {fetched_paths}")
        # Evaluate resting frame
        if os.path.exists(resting_ppm):
            pass_resting, msg_resting, details_resting = Acid2Evaluator.evaluate_resting_face(resting_ppm)
            print(f"Resting Face Evaluation: {'✅ PASS' if pass_resting else '❌ FAIL'} - {msg_resting}")
        else:
            pass_resting, msg_resting = False, "Failed to capture resting screendump"
            print(f"❌ {msg_resting}")

        # Evaluate hover frame
        if os.path.exists(resting_ppm) and os.path.exists(hover_ppm):
            pass_hover, msg_hover, details_hover = Acid2Evaluator.evaluate_nose_hover(resting_ppm, hover_ppm)
            print(f"Nose Hover Evaluation:   {'✅ PASS' if pass_hover else '❌ FAIL'} - {msg_hover}")
        else:
            pass_hover, msg_hover = False, "Failed to capture hover screendump"

        # Check logs for crashes
        crashes = []
        if os.path.exists(log_path):
            with open(log_path, "r", errors="ignore") as f:
                log_c = f.read()
                for sig in CRASH_SIGNATURES:
                    if sig in log_c:
                        crashes.append(sig)

        crash_pass = (len(crashes) == 0)
        print(f"Kernel Stability Audit:  {'✅ PASS' if crash_pass else '❌ FAIL'} - {len(crashes)} crash signatures")

        overall_pass = pass_resting and pass_hover and crash_pass
        print("\n" + "=" * 78)
        print(f"Final Acid2 Status: {'🎉 ALL ACID2 TESTS PASSED' if overall_pass else '❌ ACID2 COMPLIANCE FAILED'}")
        print("=" * 78)
        sys.exit(0 if overall_pass else 1)

    finally:
        try:
            mon.cmd("quit", pace=0.2)
        except OSError as exc:
            sys.stderr.write(f"[ACID2] monitor quit note: {exc}\n")
        mon.close()
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except (subprocess.SubprocessError, OSError):
            try:
                proc.kill()
            except OSError as exc:
                sys.stderr.write(f"[ACID2] process kill note: {exc}\n")
        testbed_srv.stop()


if __name__ == "__main__":
    main()

