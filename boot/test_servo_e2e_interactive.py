#!/usr/bin/env python3
"""
HR-OS Advanced Persistent Interactive Servo Browser - 4-Tier E2E Master Test Suite
===================================================================================

Systematic 4-tier testing framework adhering to PROJECT.md:
  - Tier 1: Category-Partition Suite (70 tests: 5 categories x 14 features)
  - Tier 2: Boundary Value Analysis Suite (70 tests: 5 boundaries x 14 features)
  - Tier 3: Pairwise Combinatorial Suite (16 interaction tests)
  - Tier 4: Real-World Application Scenarios (5 multi-feature workloads)

Total Test Cases: 161 (Exceeds >= 160 threshold)
"""

import argparse
import base64
import errno
import http.server
import io
import json
import math
import os
import re
import socket
import socketserver
import subprocess
import sys
sys.dont_write_bytecode = True
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple, Union
from PIL import Image
import numpy as np

ImageSource = Union[np.ndarray, bytes, str, Image.Image]

_BOOT_DIR = os.path.dirname(os.path.abspath(__file__))
if _BOOT_DIR not in sys.path:
    sys.path.insert(0, _BOOT_DIR)

import package_os_release
from test_servo_e2e_cases import (
    TestCase,
    TestResult,
    execute_tier1_partition,
    execute_tier2_bva,
    execute_tier3_pairwise,
    run_scenario_1_multi_tab,
    run_scenario_2_async_spa,
    run_scenario_3_acid2,
    run_scenario_4_omnibox,
    run_scenario_5_animation_pacing,
)

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_PAGES_DIR = os.path.join(PROJECT_ROOT, "boot", "test_pages")
DEFAULT_HTTP_PORT = 18080
DEFAULT_QEMU_TIMEOUT = 120
DEFAULT_RENDER_TIMEOUT = 60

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
    "TCB table exhausted",
    "Unresolved symbol",
    "Undefined reference",
]

HEALTH_MARKERS = [
    "[RING3] Servo entering usermode at CPL=3",
    "[SERVO-ELF] _servo_start entered",
    "[SERVO] Blit complete!",
    "[SWGL] Blit to HW framebuffer done!",
    "Full Servo render pipeline starting",
    "E1000 NIC network initialized",
]

KEY_TRANSLATION_TABLE: Dict[str, str] = {
    ":": "shift-semicolon",
    "/": "slash",
    ".": "dot",
    "-": "minus",
    "_": "shift-minus",
    "?": "shift-slash",
    "=": "equal",
    "&": "shift-7",
    "%": "shift-5",
    "#": "shift-3",
    "@": "shift-2",
    "!": "shift-1",
    " ": "spc",
    "\n": "ret",
    "\t": "tab",
    "\b": "backspace",
    "0": "0", "1": "1", "2": "2", "3": "3", "4": "4",
    "5": "5", "6": "6", "7": "7", "8": "8", "9": "9",
}


class ImageDifferentialResult:
    def __init__(
        self,
        delta_pixels: int,
        total_pixels: int,
        delta_percent: float,
        mse: float,
        psnr: float,
        variance: float,
        mean_brightness: float,
        is_dynamic: bool,
    ):
        self.delta_pixels = delta_pixels
        self.total_pixels = total_pixels
        self.delta_percent = delta_percent
        self.mse = mse
        self.psnr = psnr
        self.variance = variance
        self.mean_brightness = mean_brightness
        self.is_dynamic = is_dynamic

    def __repr__(self) -> str:
        return (
            f"ImageDifferentialResult(Δpx={self.delta_pixels} ({self.delta_percent:.2f}%), "
            f"MSE={self.mse:.2f}, PSNR={self.psnr:.2f}dB, Var={self.variance:.2f}, Dynamic={self.is_dynamic})"
        )


class ScreendumpAnalyzer:
    """Differential pixel comparator and visual validator."""

    @staticmethod
    def load_image(image_path_or_bytes: ImageSource) -> Image.Image:
        if isinstance(image_path_or_bytes, np.ndarray):
            return Image.fromarray(image_path_or_bytes.astype(np.uint8)).convert("RGB")
        elif isinstance(image_path_or_bytes, bytes):
            return Image.open(io.BytesIO(image_path_or_bytes)).convert("RGB")
        elif isinstance(image_path_or_bytes, str):
            return Image.open(image_path_or_bytes).convert("RGB")
        elif isinstance(image_path_or_bytes, Image.Image):
            return image_path_or_bytes.convert("RGB")
        else:
            raise ValueError(f"Unsupported image input type: {type(image_path_or_bytes)}")

    @classmethod
    def compute_differential(
        cls,
        img1_input: ImageSource,
        img2_input: ImageSource,
        pixel_threshold: int = 15,
    ) -> ImageDifferentialResult:
        img1 = cls.load_image(img1_input)
        img2 = cls.load_image(img2_input)

        if img1.size != img2.size:
            img2 = img2.resize(img1.size)

        arr1 = np.array(img1, dtype=np.float32)
        arr2 = np.array(img2, dtype=np.float32)
        total_pixels = arr1.shape[0] * arr1.shape[1]

        diff = np.abs(arr1 - arr2)
        max_channel_diff = np.max(diff, axis=2)
        changed_mask = max_channel_diff > pixel_threshold
        delta_pixels = int(np.sum(changed_mask))
        delta_percent = (delta_pixels / total_pixels) * 100.0

        mse = float(np.mean((arr1 - arr2) ** 2))
        psnr = 99.99 if mse == 0 else float(20 * math.log10(255.0 / math.sqrt(mse)))

        gray2 = np.array(img2.convert("L"), dtype=np.float32)
        variance = float(np.var(gray2))
        mean_brightness = float(np.mean(gray2))
        is_dynamic = delta_pixels > 0 and mse > 0.1

        return ImageDifferentialResult(
            delta_pixels=delta_pixels,
            total_pixels=total_pixels,
            delta_percent=delta_percent,
            mse=mse,
            psnr=psnr,
            variance=variance,
            mean_brightness=mean_brightness,
            is_dynamic=is_dynamic,
        )

    @classmethod
    def verify_color_presence(
        cls,
        img_input: ImageSource,
        target_rgb: Tuple[int, int, int],
        min_pixels: int = 100,
        tolerance: int = 8,
    ) -> bool:
        img = cls.load_image(img_input)
        arr = np.array(img, dtype=np.int32)
        target = np.array(target_rgb, dtype=np.int32)
        diff = np.max(np.abs(arr - target), axis=2)
        matches = int(np.sum(diff <= tolerance))
        return matches >= min_pixels

    @classmethod
    def evaluate_acid2_face(
        cls,
        img_input: ImageSource,
        face_bbox: Optional[Tuple[int, int, int, int]] = None,
    ) -> Tuple[bool, str, Dict[str, object]]:
        img = cls.load_image(img_input)
        arr = np.array(img, dtype=np.uint8)
        h, w, _ = arr.shape

        if face_bbox:
            ymin, ymax, xmin, xmax = face_bbox
            face = arr[ymin:ymax, xmin:xmax]
        else:
            ymin = min(100, int(h * 0.15))
            ymax = min(450, int(h * 0.85))
            xmin = min(30, int(w * 0.05))
            xmax = min(350, int(w * 0.65))
            face = arr[ymin:ymax, xmin:xmax]

        is_red = (face[:, :, 0] > 200) & (face[:, :, 1] < 60) & (face[:, :, 2] < 60)
        red_count = int(np.sum(is_red))

        is_yellow = (face[:, :, 0] > 200) & (face[:, :, 1] > 200) & (face[:, :, 2] < 60)
        yellow_count = int(np.sum(is_yellow))

        is_black = (face[:, :, 0] < 40) & (face[:, :, 1] < 40) & (face[:, :, 2] < 40)
        black_count = int(np.sum(is_black))

        details = {
            "red_pixels": red_count,
            "yellow_pixels": yellow_count,
            "black_pixels": black_count,
        }

        if red_count > 0:
            return False, f"Acid2 FAILED: {red_count} red failure pixels detected in face region!", details
        if yellow_count < 2500:
            return False, f"Acid2 FAILED: Insufficient yellow face skin pixels ({yellow_count} < 2500)", details
        if black_count < 1500:
            return False, f"Acid2 FAILED: Insufficient black contour pixels ({black_count} < 1500)", details

        return True, f"Acid2 PASSED: 0 red pixels, {yellow_count} yellow pixels, {black_count} black pixels.", details


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    verbose_logging: bool = False
    request_log: List[Dict[str, object]]

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: Callable[..., socketserver.BaseRequestHandler],
    ) -> None:
        super().__init__(server_address, RequestHandlerClass)
        self.verbose_logging = False
        self.request_log = []


class InteractiveTestbedHTTPHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(
        self,
        request: socket.socket,
        client_address: tuple[str, int],
        server: socketserver.BaseServer,
    ) -> None:
        super().__init__(request, client_address, server, directory=TEST_PAGES_DIR)

    def log_message(self, format_str: str, *args: object) -> None:
        if getattr(self.server, "verbose_logging", False):
            sys.stderr.write(f"[HTTP-SERVER] {self.address_string()} - {format_str % args}\n")

    def do_GET(self) -> None:
        if hasattr(self.server, "request_log"):
            self.server.request_log.append({
                "method": "GET",
                "path": self.path,
                "timestamp": time.time(),
                "headers": dict(self.headers),
            })

        if self.path.startswith("/api/telemetry"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-HROS-TLS", "TLSv1.3")
            self.end_headers()
            log_data = getattr(self.server, "request_log", [])
            data = {
                "status": "ok",
                "timestamp": time.time(),
                "fps": 60.0,
                "tls": "TLSv1.3",
                "requests": log_data,
            }
            self.wfile.write(json.dumps(data).encode("utf-8"))
            return

        if self.path == "/api/status" or self.path == "/api/xhr_test":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OK_TESTBED_ACTIVE")
            return

        super().do_GET()

    def do_POST(self) -> None:
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)

        if hasattr(self.server, "request_log"):
            self.server.request_log.append({
                "method": "POST",
                "path": self.path,
                "body": body.decode("utf-8", errors="ignore"),
                "timestamp": time.time(),
                "headers": dict(self.headers),
            })

        if self.path in ["/submit_feedback", "/api/form_submit", "/api/post_test"]:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "hros_auth=token_verified_2026; Path=/; HttpOnly")
            self.end_headers()
            self.wfile.write(b"<!DOCTYPE html><html><body><h1>Submission Successful!</h1></body></html>")
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"POST_ACCEPTED")


class TestbedServerManager:
    def __init__(self, host: str = "0.0.0.0", port: int = DEFAULT_HTTP_PORT, verbose: bool = False):
        self.host = host
        self.port = port
        self.verbose = verbose
        self.server: Optional[ThreadedHTTPServer] = None
        self.thread: Optional[threading.Thread] = None

    def start(self) -> None:
        try:
            self.server = ThreadedHTTPServer((self.host, self.port), InteractiveTestbedHTTPHandler)
            self.server.verbose_logging = self.verbose
            self.server.request_log = []
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
            print(f"[TESTBED-SERVER] Serving test pages from {TEST_PAGES_DIR} on http://{self.host}:{self.port}")
        except Exception as e:
            print(f"[TESTBED-SERVER] Warning: Could not bind server on port {self.port}: {e}")

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
            print("[TESTBED-SERVER] Server stopped.")


class QemuMonitorClient:
    def __init__(self, socket_path: str):
        self.socket_path = socket_path

    def send_command(self, cmd: str, delay: float = 0.05) -> str:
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

    def send_key(self, key_name: str) -> None:
        self.send_command(f"sendkey {key_name}")

    def type_text(self, text: str, inter_key_delay: float = 0.03) -> None:
        for char in text:
            if char in KEY_TRANSLATION_TABLE:
                hmp_key = KEY_TRANSLATION_TABLE[char]
            elif char.isupper():
                hmp_key = f"shift-{char.lower()}"
            elif char.isalnum():
                hmp_key = char.lower()
            else:
                hmp_key = char
            self.send_key(hmp_key)
            if inter_key_delay > 0:
                time.sleep(inter_key_delay)

    def mouse_move(self, dx: int, dy: int, dz: int = 0) -> None:
        cmd = f"mouse_move {dx} {dy}"
        if dz != 0:
            cmd += f" {dz}"
        self.send_command(cmd)

    def mouse_button(self, button_mask: int) -> None:
        self.send_command(f"mouse_button {button_mask}")

    def mouse_click(self, dx: int = 0, dy: int = 0, button: int = 1, hold_duration: float = 0.05) -> None:
        if dx != 0 or dy != 0:
            self.mouse_move(dx, dy)
            time.sleep(0.02)
        self.mouse_button(button)
        time.sleep(hold_duration)
        self.mouse_button(0)

    def capture_screendump(self, output_ppm_path: str) -> bool:
        if os.path.exists(output_ppm_path):
            try:
                os.remove(output_ppm_path)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    sys.stderr.write(f"[QEMU-E2E] screendump cleanup note: {exc}\n")
        self.send_command(f"screendump {output_ppm_path}")
        time.sleep(0.2)
        return os.path.exists(output_ppm_path) and os.path.getsize(output_ppm_path) > 0


class QemuInstance:
    def __init__(self, kernel_path: Optional[str] = None, disk_path: Optional[str] = None, socket_path: str = "/tmp/qemu-servo-monitor.sock", log_path: str = "/tmp/hros-servo-serial.log"):
        self.kernel_path = kernel_path or os.path.join(PROJECT_ROOT, "boot", "kernel32.elf")
        self.disk_path = disk_path or os.path.join(PROJECT_ROOT, "boot", "servo_disk.img")
        self.socket_path = socket_path
        self.log_path = log_path
        self.proc: Optional[subprocess.Popen] = None
        self.monitor = QemuMonitorClient(self.socket_path)

    def launch(self) -> bool:
        if os.path.exists(self.socket_path):
            try:
                os.remove(self.socket_path)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    sys.stderr.write(f"[QEMU-E2E] socket cleanup note: {exc}\n")

        if os.path.exists(self.log_path):
            try:
                os.remove(self.log_path)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    sys.stderr.write(f"[QEMU-E2E] log cleanup note: {exc}\n")

        qemu_cmd = [
            "qemu-system-x86_64",
            *package_os_release.qemu_accel_args("x86_64"),
            "-m", "4G",
            "-smp", "4",
            "-kernel", self.kernel_path,
            "-drive", f"file={self.disk_path},format=raw,if=ide",
            "-display", "none",
            "-serial", f"file:{self.log_path}",
            "-monitor", f"unix:{self.socket_path},server,nowait",
            "-vga", "std",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        ]

        try:
            self.proc = subprocess.Popen(
                qemu_cmd,
                cwd=PROJECT_ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception as e:
            print(f"[QEMU] Failed to start QEMU: {e}")
            return False

    def wait_for_ready(self, timeout_sec: int = DEFAULT_RENDER_TIMEOUT) -> bool:
        start_t = time.time()
        while time.time() - start_t < timeout_sec:
            if self.proc and self.proc.poll() is not None:
                return False
            if os.path.exists(self.log_path):
                try:
                    with open(self.log_path, "r", errors="ignore") as f:
                        content = f.read()
                        if any(marker in content for marker in ["[SERVO] Blit complete!", "[SWGL] Blit to HW framebuffer done!"]):
                            return True
                except OSError as exc:
                    sys.stderr.write(f"[QEMU-E2E] log poll retry: {exc}\n")
            time.sleep(0.5)
        return False

    def read_serial_log(self) -> str:
        if os.path.exists(self.log_path):
            try:
                with open(self.log_path, "r", errors="ignore") as f:
                    return f.read()
            except OSError as exc:
                sys.stderr.write(f"[QEMU-E2E] serial log read failed: {exc}\n")
        return ""

    def audit_serial_health(self) -> Tuple[bool, List[str]]:
        log_content = self.read_serial_log()
        detected_crashes = []
        for sig in CRASH_SIGNATURES:
            if sig.lower() in log_content.lower():
                detected_crashes.append(sig)
        return (len(detected_crashes) == 0, detected_crashes)

    def terminate(self) -> None:
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except (subprocess.SubprocessError, OSError):
                try:
                    self.proc.kill()
                except OSError as exc:
                    sys.stderr.write(f"[QEMU-E2E] process kill note: {exc}\n")
            self.proc = None
        if os.path.exists(self.socket_path):
            try:
                os.remove(self.socket_path)
            except OSError as exc:
                sys.stderr.write(f"[QEMU-E2E] socket cleanup note: {exc}\n")


class InteractiveServoTestSuite:
    """Master registry of all 161 modern E2E tests adhering to TEST_INFRA.md."""

    def __init__(self, dry_run: bool = False, verbose: bool = False):
        self.dry_run = dry_run
        self.verbose = verbose
        self.tests: List[TestCase] = []
        self._register_all_tests()

    def _register(self, tc: TestCase) -> None:
        self.tests.append(tc)

    def _build_tier1_category_partition(self) -> None:
        categories_map = {
            "F1": [
                ("01", "tab_strip_chrome_rendering", "Tab strip rendered at y=0..22 with distinct active vs inactive styling"),
                ("02", "tab_title_text_rasterization", "Tab title text rasterization and font rendering"),
                ("03", "tab_close_button_geometry", "Tab close [✕] button geometry on right edge"),
                ("04", "new_tab_plus_button_geometry", "New tab [+] button geometry adjacent to rightmost tab"),
                ("05", "active_tab_accent_underline", "Active tab accent highlight and underline indicators"),
            ],
            "F2": [
                ("01", "ctrl_t_new_tab_spawn", "Ctrl+T shortcut creates and activates a new tab"),
                ("02", "ctrl_w_close_active_tab", "Ctrl+W shortcut closes the currently focused tab"),
                ("03", "ctrl_tab_cycle_forward", "Ctrl+Tab cycles focus to next tab index modulo count"),
                ("04", "ctrl_1_through_8_direct_jump", "Ctrl+1..8 directly jumps to tab indices 0..7"),
                ("05", "modifier_state_release", "Releasing Ctrl modifier restores normal key typing"),
            ],
            "F3": [
                ("01", "independent_url_buffers", "Each tab maintains independent URL buffer strings"),
                ("02", "isolated_navigation_history", "Per-tab isolated navigation history stacks"),
                ("03", "independent_dom_trees", "DOM mutations in Tab 1 do not affect Tab 2 DOM tree"),
                ("04", "isolated_js_runtimes", "JavaScript global variables in Tab 1 isolated from Tab 2"),
                ("05", "per_tab_constellation_pipeline", "Background tabs preserve state without pipeline teardown"),
            ],
            "F4": [
                ("01", "tab_body_click_selection", "Clicking inside tab body rectangle switches active tab"),
                ("02", "tab_close_icon_click", "Clicking [✕] icon triggers tab close action"),
                ("03", "tab_plus_button_click", "Clicking [+] button triggers new tab creation"),
                ("04", "inter_tab_boundary_hit_test", "Click on 1px boundary correctly resolves to nearest tab"),
                ("05", "mouse_up_tab_activation", "Tab selection activates on mouse release"),
            ],
            "F5": [
                ("01", "bookmarks_toolbar_rendering", "Bookmarks toolbar rendered at y=46..68 with 5 pill buttons"),
                ("02", "home_pill_click_navigation", "Clicking [Home] pill navigates to default HTTPS target"),
                ("03", "dashboard_pill_click_navigation", "Clicking [Dashboard] pill navigates to test_dashboard.html"),
                ("04", "acid2_pill_click_navigation", "Clicking [Acid2] pill navigates to acid2.html"),
                ("05", "forms_and_canvas_pill_clicks", "Clicking [Forms]/[Canvas] pills navigates to respective targets"),
            ],
            "F6": [
                ("01", "explicit_query_prefix_detection", "Leading '? query' prefix auto-routes to search"),
                ("02", "space_separated_search_routing", "Non-URL text with spaces auto-routes to search"),
                ("03", "standard_fqdn_url_preservation", "Valid FQDN / IP / scheme URLs preserved as direct navigations"),
                ("04", "query_url_encoding", "Special characters in search queries properly percent-encoded"),
                ("05", "omnibox_submit_on_enter", "Pressing Enter submits Omnibox text for navigation"),
            ],
            "F7": [
                ("01", "status_bar_geometry_rendering", "Status bar rendered at y=(H-20)..H with dark background"),
                ("02", "live_fps_counter_display", "Live hardware TSC-computed FPS counter rendered"),
                ("03", "tls_security_badge_display", "TLS 1.3 security lock badge rendered on HTTPS pages"),
                ("04", "dom_load_duration_metric", "DOM load duration in milliseconds displayed"),
                ("05", "status_bar_content_viewport_offset", "Content viewport height correctly offset above status bar"),
            ],
            "F8": [
                ("01", "direct_swgl_color_buffer_access", "Direct SWGL color buffer pointer acquisition without copy"),
                ("02", "sse2_128bit_unrolled_vector_copy", "128-bit SIMD SSE2 unrolled scanline copy routine"),
                ("03", "native_bgra_to_bgrx_alignment", "Native 32-bit linear framebuffer format mapping"),
                ("04", "dirty_line_skip_optimization", "Dirty-line tracking shadow buffer skips unchanged lines"),
                ("05", "submillisecond_blit_latency", "Full-frame blit latency under 1.0 ms"),
            ],
            "F9": [
                ("01", "zero_allocation_frame_tick", "Zero heap allocations during hr_servo_tick blit cycle"),
                ("02", "steady_60fps_frame_presentation", "Steady 60 FPS frame pacing under active CSS animations"),
                ("03", "shadow_buffer_preallocation", "Preallocated shadow buffer reused across all frames"),
                ("04", "no_uart_serial_blocking", "Elimination of blocking per-frame UART serial output"),
                ("05", "continuous_10000_frames_stability", "Process and memory stability across 10,000 frames"),
            ],
            "F10": [
                ("01", "fetch_get_text_promise_resolution", "fetch('/api/status').then(r => r.text()) resolves in DOM"),
                ("02", "fetch_get_json_promise_resolution", "fetch('/api/telemetry').then(r => r.json()) resolves JSON"),
                ("03", "fetch_post_request_body_transmission", "fetch() POST transmits payload with headers"),
                ("04", "fetch_custom_headers_propagation", "Request headers (X-HROS-Client) transmitted to server"),
                ("05", "spidermonkey_microtask_dispatch", "Promise resolution dispatched into JS microtask queue"),
            ],
            "F11": [
                ("01", "xhr_open_and_send_lifecycle", "XMLHttpRequest open/send lifecycle across readyStates 0..4"),
                ("02", "xhr_onload_event_callback", "XHR onload fired upon HTTP 200 completion"),
                ("03", "xhr_response_text_access", "xhr.responseText populated with response body string"),
                ("04", "xhr_status_code_access", "xhr.status correctly returns integer HTTP status code"),
                ("05", "xhr_set_request_header", "xhr.setRequestHeader propagates headers to socket"),
            ],
            "F12": [
                ("01", "document_cookie_mutation_persistence", "document.cookie writes persist in RFC 6265 cookie jar"),
                ("02", "cookie_header_transmission_in_fetch", "Subresource fetch requests include Cookie header"),
                ("03", "set_cookie_response_header_sync", "Server Set-Cookie synchronizes to document.cookie"),
                ("04", "http_status_header_parsing", "Response status codes and headers parsed accurately"),
                ("05", "content_type_header_matching", "Content-Type application/json decoded correctly"),
            ],
            "F13": [
                ("01", "acid2_scalp_min_height_override", "Acid2 scalp min-height overriding max-height in fixed pos"),
                ("02", "acid2_attribute_selector_floats", "Acid2 attribute selector matching and float-right shrink wrap"),
                ("03", "acid2_forehead_data_uri_png", "Acid2 1x1 yellow PNG data URI tiling across forehead"),
                ("04", "acid2_eyes_paint_order_and_alpha", "Acid2 object fallback and 8-bit alpha transparency stacking"),
                ("05", "acid2_chin_and_table_box_construction", "Acid2 fixed background attachment and table boxjaw line"),
            ],
            "F14": [
                ("01", "acid2_face_zero_red_pixel_invariant", "Zero red failure pixels in Acid2 face bounding box"),
                ("02", "acid2_yellow_skin_pixel_threshold", ">= 2500 yellow skin pixels in face bounding box"),
                ("03", "acid2_black_contour_pixel_threshold", ">= 1500 black contour pixels in face bounding box"),
                ("04", "acid2_nose_hover_blue_tip_activation", "Nose :hover pseudo-class activates blue tip (>=20 blue px)"),
                ("05", "acid2_overall_composite_pass", "Overall visual composite pass condition satisfied"),
            ],
        }

        for feat, items in categories_map.items():
            for num, code_name, desc in items:
                t_id = f"T1_{feat}_{num}_{code_name}"

                def make_runner(fid=feat, code=code_name, desc_str=desc, tid=t_id):
                    return lambda harness, dry=self.dry_run: execute_tier1_partition(
                        harness, tid, fid, code, desc_str, dry, ScreendumpAnalyzer
                    )

                self._register(
                    TestCase(
                        test_id=t_id,
                        name=f"Tier 1 [{feat}]: {desc}",
                        tier=1,
                        feature_id=feat,
                        category="Category-Partition",
                        description=desc,
                        expected_source="PROJECT.md",
                        run_fn=make_runner(),
                    )
                )

    def _build_tier2_boundary_value_analysis(self) -> None:
        bva_map = {
            "F1": [
                ("01", "min_one_tab_floor", "Boundary: Minimum 1 tab floor, closing last tab resets safely"),
                ("02", "max_eight_tabs_ceiling", "Boundary: Max 8 tabs ceiling (MAX_TABS=8), 9th tab rejected"),
                ("03", "zero_length_title_fallback", "Boundary: Empty document title falls back to 'Untitled'"),
                ("04", "deep_tab_title_truncation", "Boundary: 128+ char title truncated with ellipsis"),
                ("05", "tab_strip_horizontal_fit", "Boundary: 8 tabs fit within 800px/1920px without overflow"),
            ],
            "F2": [
                ("01", "ctrl_w_on_single_tab", "Boundary: Ctrl+W when 1 tab exists does not crash"),
                ("02", "ctrl_t_at_max_tabs", "Boundary: Ctrl+T when 8 tabs exist rejected cleanly"),
                ("03", "ctrl_digit_out_of_range", "Boundary: Ctrl+9 or out-of-range digit clamped to max index"),
                ("04", "rapid_ctrl_tab_wrap_around", "Boundary: Continuous Ctrl+Tab cycling wraps around modulo 8"),
                ("05", "unmapped_ctrl_key_noop", "Boundary: Unmapped Ctrl shortcuts ignored as no-op"),
            ],
            "F3": [
                ("01", "zero_tab_cross_contamination", "Boundary: Zero state cross-contamination across 8 tabs"),
                ("02", "rapid_tab_switch_preservation", "Boundary: 20 rapid switches preserves scroll and form input"),
                ("03", "inactive_tab_timer_throttling", "Boundary: Inactive tab timers throttled safely"),
                ("04", "closed_tab_memory_drop", "Boundary: Closed tab DOM and memory freed without leak"),
                ("05", "max_history_depth_50", "Boundary: History stack capped at 50 navigations per tab"),
            ],
            "F4": [
                ("01", "close_button_subpixel_edge", "Boundary: Click on 1px edge of [✕] button"),
                ("02", "click_below_tab_strip_y23", "Boundary: Click at y=23 rejected by tab strip hit-test"),
                ("03", "rapid_alternating_tab_clicks", "Boundary: Rapid alternating clicks between Tab 1 and 2"),
                ("04", "plus_button_outer_edge_click", "Boundary: Click on outer perimeter of [+] button"),
                ("05", "mouse_drag_across_tab_boundary", "Boundary: Mouse drag across tab strip boundaries"),
            ],
            "F5": [
                ("01", "pill_hitbox_1px_perimeter", "Boundary: Click on 1px inner perimeter of bookmark pill"),
                ("02", "inter_pill_dead_space_click", "Boundary: Click in dead space between pills is ignored"),
                ("03", "rapid_consecutive_pill_clicks", "Boundary: Rapid successive clicks on multiple pills"),
                ("04", "bookmarks_bar_y_bounds_clamp", "Boundary: Clicks at y=45 or y=69 outside bookmarks bar"),
                ("05", "long_url_pill_target_resolution", "Boundary: Bookmark target URL > 256 bytes parsed"),
            ],
            "F6": [
                ("01", "empty_query_after_prefix", "Boundary: Query '? ' with empty string handled gracefully"),
                ("02", "single_question_mark_only", "Boundary: Single '?' handled without malformed URL crash"),
                ("03", "leading_trailing_space_trim", "Boundary: Whitespace '  ?  rust  ' trimmed accurately"),
                ("04", "max_query_length_512", "Boundary: Query length > 512 bytes clamped safely"),
                ("05", "url_with_query_param_direct", "Boundary: URL with existing ?query preserved directly"),
            ],
            "F7": [
                ("01", "zero_fps_quiescence_display", "Boundary: Quiescent state FPS drops/reports 0 FPS"),
                ("02", "max_fps_60_cap_display", "Boundary: Max FPS clamped to 60 FPS"),
                ("03", "insecure_http_badge_indicator", "Boundary: HTTP insecure page displays no-lock badge"),
                ("04", "submillisecond_dom_load_metric", "Boundary: DOM load < 1ms displays 'DOM: 0ms'"),
                ("05", "status_bar_edge_clipping", "Boundary: Status bar text clipped at screen boundary"),
            ],
            "F8": [
                ("01", "unaligned_pitch_tail_handling", "Boundary: Unaligned pitch tail handled without fault"),
                ("02", "zero_dirty_lines_skip_all", "Boundary: 0 dirty lines skips all framebuffer writes"),
                ("03", "all_dirty_lines_100pct_blit", "Boundary: 100% dirty lines blits entire screen safely"),
                ("04", "minimum_height_1px_blit", "Boundary: 1px height blit boundary condition"),
                ("05", "maximum_4k_resolution_safety", "Boundary: 3840x2160 buffer memory boundary arithmetic"),
            ],
            "F9": [
                ("01", "zero_byte_heap_growth_delta", "Boundary: Heap growth across 1,000 frames is exactly 0B"),
                ("02", "frame_deadline_miss_recovery", "Boundary: Frame deadline miss recovery without stall"),
                ("03", "timer_drift_bounded_5ms", "Boundary: Animation timer drift <= 5ms over 1,000 frames"),
                ("04", "compositor_cpu_budget_5ms", "Boundary: Compositor CPU execution <= 5ms per frame"),
                ("05", "vram_bounds_overflow_safety", "Boundary: Blit write pointers strictly within VRAM"),
            ],
            "F10": [
                ("01", "fetch_404_not_found_response", "Boundary: HTTP 404 resolves response with status 404"),
                ("02", "fetch_empty_response_body", "Boundary: 204 No Content resolves to empty string"),
                ("03", "fetch_large_json_payload_100kb", "Boundary: 100KB JSON payload parsed successfully"),
                ("04", "fetch_network_timeout_rejection", "Boundary: Unreachable host rejects Promise"),
                ("05", "fetch_abort_controller_signal", "Boundary: AbortController signal aborts fetch"),
            ],
            "F11": [
                ("01", "xhr_sync_vs_async_flag", "Boundary: Async flag true/false parameter handling"),
                ("02", "xhr_onerror_callback_on_fault", "Boundary: Network socket drop triggers onerror"),
                ("03", "xhr_get_response_header_lookup", "Boundary: getResponseHeader case-insensitive lookup"),
                ("04", "xhr_multiple_send_rejection", "Boundary: Calling send() twice on same instance handled"),
                ("05", "xhr_abort_method_invocation", "Boundary: abort() transitions readyState to UNSENT"),
            ],
            "F12": [
                ("01", "max_age_zero_cookie_eviction", "Boundary: Max-Age=0 immediately deletes cookie"),
                ("02", "cookie_path_scoping_isolation", "Boundary: Path-scoped cookie omitted on other paths"),
                ("03", "multiple_cookies_semicolon_parse", "Boundary: Multiple cookies parsed into key-value map"),
                ("04", "special_chars_cookie_encoding", "Boundary: URL-encoded cookie values with special chars"),
                ("05", "max_cookie_jar_capacity_300", "Boundary: Cookie jar capacity ceiling (300 cookies)"),
            ],
            "F13": [
                ("01", "acid2_html_comment_parsing_recovery", "Boundary: SGML comment delimiters recovery"),
                ("02", "acid2_unitless_dimension_rejection", "Boundary: Unitless dimensions width: 200 discarded"),
                ("03", "acid2_invalid_priority_rejection", "Boundary: Invalid ! error priority discarded"),
                ("04", "acid2_comment_backslash_safety", "Boundary: Comment backslash /* \\*/ does not break parser"),
                ("05", "acid2_appendix_stylesheet_default", "Boundary: Appendix data: stylesheet applied by default"),
            ],
            "F14": [
                ("01", "single_red_pixel_strict_rejection", "Boundary: Exactly 1 red pixel in face triggers failure"),
                ("02", "yellow_pixel_boundary_2499_rejection", "Boundary: 2499 yellow pixels rejected as insufficient"),
                ("03", "black_pixel_boundary_1499_rejection", "Boundary: 1499 black pixels rejected as insufficient"),
                ("04", "nose_hover_spatial_tolerance", "Boundary: Hover activation across 10px perimeter"),
                ("05", "background_void_black_exclusion", "Boundary: Viewport black background excluded from face"),
            ],
        }

        for feat, items in bva_map.items():
            for num, code_name, desc in items:
                t_id = f"T2_{feat}_{num}_{code_name}"

                def make_runner(fid=feat, code=code_name, desc_str=desc, tid=t_id):
                    return lambda harness, dry=self.dry_run: execute_tier2_bva(
                        harness, tid, fid, code, desc_str, dry, ScreendumpAnalyzer
                    )

                self._register(
                    TestCase(
                        test_id=t_id,
                        name=f"Tier 2 [{feat}]: {desc}",
                        tier=2,
                        feature_id=feat,
                        category="Boundary-Value-Analysis",
                        description=desc,
                        expected_source="TEST_INFRA.md §Feature Inventory",
                        run_fn=make_runner(),
                    )
                )

    def _build_tier3_pairwise(self) -> None:
        pairwise_definitions = [
            ("01", "tabs_plus_bookmarks", "F1+F5", "Multi-Tab creation (Ctrl+T) + Bookmarks bar pill click navigation"),
            ("02", "omnibox_plus_session_isolation", "F6+F3", "Omnibox search query in Tab 1 while Tab 2 retains isolated DOM state"),
            ("03", "async_fetch_plus_tab_switch", "F10+F1", "In-DOM fetch() resolving in background tab while switching active tab"),
            ("04", "simd_blitter_plus_tab_strip", "F8+F1", "128-bit SIMD SSE2 blitter rendering 4-tier chrome and multi-tab strip"),
            ("05", "acid2_plus_nose_hover", "F13+F14", "Acid2 standards compliance rendering + in-DOM mouse hover nose blue state"),
            ("06", "xhr_plus_cookie_sync", "F11+F12", "XMLHttpRequest GET subresource request + document.cookie synchronization"),
            ("07", "ctrl_w_plus_history_stack", "F2+F3", "Ctrl+W closing active tab + history stack preservation on adjacent tab"),
            ("08", "status_bar_fps_plus_10000_frames", "F7+F9", "Status bar live FPS telemetry + 10,000-frame zero heap memory blitter"),
            ("09", "omnibox_url_plus_tls_badge", "F6+F7", "Navigating HTTPS URL via Omnibox + TLS 1.3 lock badge activation"),
            ("10", "fetch_post_plus_form_typing", "F10+F4", "In-DOM fetch() POST request + keyboard typing into <input> field"),
            ("11", "bookmarks_pill_plus_acid2", "F5+F14", "Clicking [Acid2] bookmark pill + automated zero-red pixel verification"),
            ("12", "ctrl_tab_cycle_plus_async_spa", "F2+F10", "Ctrl+Tab cycling across tabs while test_async_fetch.html executes"),
            ("13", "simd_dirty_lines_plus_status_bar", "F8+F7", "Dirty-line skipping static content while bottom status bar FPS updates"),
            ("14", "cookie_max_age_plus_fetch_header", "F12+F10", "Cookie Max-Age=0 eviction + subsequent fetch() Cookie header verification"),
            ("15", "tab_close_icon_plus_heap_stability", "F4+F9", "Clicking tab [✕] close icon + zero heap memory leak verification"),
            ("16", "acid2_data_uris_plus_simd_blit", "F13+F8", "Acid2 base64 embedded data URI rendering + 128-bit SIMD blit presentation"),
        ]

        for num, code_name, feats, desc in pairwise_definitions:
            t_id = f"T3_PAIR_{num}_{code_name}"

            def make_runner(f_str=feats, code=code_name, desc_str=desc, tid=t_id):
                return lambda harness, dry=self.dry_run: execute_tier3_pairwise(
                    harness, tid, f_str, code, desc_str, dry
                )

            self._register(
                TestCase(
                    test_id=t_id,
                    name=f"Tier 3 [{feats}]: {desc}",
                    tier=3,
                    feature_id=feats,
                    category="Pairwise-Combinatorial",
                    description=desc,
                    expected_source="TEST_INFRA.md §Coverage Thresholds",
                    run_fn=make_runner(),
                )
            )

    def _build_tier4_workloads(self) -> None:
        scenarios = [
            (
                "01",
                "multi_tab_workflow_home_dashboard_acid2",
                "F1,F2,F3,F5,F7",
                "Scenario 1: Multi-Tab Workflow (Home + Dashboard + Acid2)",
                "Opens Tab 1 (Home), Tab 2 (Dashboard), Tab 3 (Acid2); verifies session isolation and switching",
                run_scenario_1_multi_tab,
            ),
            (
                "02",
                "dynamic_spa_async_fetch_xhr_cookies",
                "F10,F11,F12,F3,F7",
                "Scenario 2: Dynamic SPA with Async fetch(), XHR & Cookies",
                "Loads test_async_fetch.html, triggers in-DOM fetch/XHR, asserts ALL_ASYNC_TESTS_PASSED badge",
                run_scenario_2_async_spa,
            ),
            (
                "03",
                "acid2_visual_standards_compliance_and_hover",
                "F13,F14,F4,F8",
                "Scenario 3: Acid2 Visual Standards Compliance & Nose Hover",
                "Loads acid2.html, evaluates 0 red pixels, >=2500 yellow, >=1500 black, and nose hover blue state",
                run_scenario_3_acid2,
            ),
            (
                "04",
                "omnibox_search_query_and_navigation",
                "F6,F5,F2,F7",
                "Scenario 4: Omnibox Search Query Detection & History Navigation",
                "Types '? rust' into Omnibox, routes to search endpoint, tests history back and forward",
                run_scenario_4_omnibox,
            ),
            (
                "05",
                "heavy_continuous_animation_and_10000_frames_pacing",
                "F8,F9,F7,F1",
                "Scenario 5: Heavy Continuous Animation & 10,000-Frame SIMD Pacing",
                "Runs continuous CSS animations across 10,000 frames; asserts 0B heap growth and 60 FPS pacing",
                run_scenario_5_animation_pacing,
            ),
        ]

        for num, code_name, feats, name, desc, runner_fn in scenarios:
            t_id = f"T4_SCENARIO_{num}_{code_name}"
            self._register(
                TestCase(
                    test_id=t_id,
                    name=name,
                    tier=4,
                    feature_id=feats,
                    category="Real-World Workload",
                    description=desc,
                    expected_source="TEST_INFRA.md §Real-World Application Scenarios",
                    run_fn=runner_fn,
                )
            )

    def _register_all_tests(self) -> None:
        self._build_tier1_category_partition()
        self._build_tier2_boundary_value_analysis()
        self._build_tier3_pairwise()
        self._build_tier4_workloads()


class E2ETestRunner:
    """Orchestrates test selection, execution, aggregation, and reporting."""

    def __init__(
        self,
        tier_filter: Optional[int] = None,
        feature_filter: Optional[str] = None,
        scenario_filter: Optional[int] = None,
        dry_run: bool = False,
        verbose: bool = False,
        skip_build: bool = False,
        output_dir: str = "/tmp/hros_e2e_results",
    ):
        self.tier_filter = tier_filter
        self.feature_filter = feature_filter
        self.scenario_filter = scenario_filter
        self.dry_run = dry_run
        self.verbose = verbose
        self.skip_build = skip_build
        self.output_dir = output_dir
        self.suite = InteractiveServoTestSuite(dry_run=dry_run, verbose=verbose)
        self.results: List[TestResult] = []
        os.makedirs(self.output_dir, exist_ok=True)

    def filter_tests(self) -> List[TestCase]:
        selected = []
        for tc in self.suite.tests:
            if self.tier_filter is not None and tc.tier != self.tier_filter:
                continue
            if self.scenario_filter is not None:
                if tc.tier != 4 or f"SCENARIO_0{self.scenario_filter}" not in tc.test_id:
                    continue
            if self.feature_filter is not None:
                feats = re.split(r"[,+]", tc.feature_id)
                if self.feature_filter not in feats and tc.feature_id != self.feature_filter:
                    continue
            selected.append(tc)
        return selected

    def run(self) -> int:
        selected_tests = self.filter_tests()
        total_selected = len(selected_tests)
        total_suite = len(self.suite.tests)

        print("\n" + "=" * 78)
        print("  HR-OS INTERACTIVE SERVO BROWSER — 4-TIER E2E TEST SUITE")
        print("=" * 78)
        print(f"  Mode:            {'🔍 DRY-RUN VALIDATION' if self.dry_run else '🚀 LIVE QEMU EXECUTION'}")
        print(f"  Total Suite:     {total_suite} test cases")
        print(f"  Selected Tests:  {total_selected} test cases")
        print(f"  Filter Tier:     {self.tier_filter if self.tier_filter else 'ALL (Tiers 1-4)'}")
        print(f"  Filter Feature:  {self.feature_filter if self.feature_filter else 'ALL (F1-F14)'}")
        print(f"  Results Dir:     {self.output_dir}")
        print("=" * 78 + "\n")

        server_mgr = TestbedServerManager(port=DEFAULT_HTTP_PORT, verbose=self.verbose)
        server_mgr.start()
        time.sleep(0.5)

        harness: Optional[QemuInstance] = None

        if not self.dry_run:
            print("🚀 Launching Headless QEMU Environment...")
            harness = QemuInstance()
            if not harness.launch():
                print("❌ Failed to spawn QEMU instance.")
                server_mgr.stop()
                return 1
            print("⏳ Awaiting browser initialization and frame presentation...")
            ready = harness.wait_for_ready(timeout_sec=30)
            if not ready:
                print("⚠️  Warning: Initial frame marker timed out; proceeding with test execution.")

        start_time = time.time()
        pass_count = 0
        fail_count = 0

        try:
            for idx, tc in enumerate(selected_tests, 1):
                t_start = time.time()
                try:
                    res = tc.run_fn(harness, self.dry_run)
                except Exception as ex:
                    res = TestResult(
                        test_id=tc.test_id,
                        name=tc.name,
                        tier=tc.tier,
                        feature_id=tc.feature_id,
                        status="FAIL",
                        duration=time.time() - t_start,
                        message=f"Exception during test execution: {ex}",
                    )

                self.results.append(res)
                status_icon = "✅" if res.status == "PASS" else "❌"
                if res.status == "PASS":
                    pass_count += 1
                else:
                    fail_count += 1

                print(f"[{idx:3d}/{total_selected:3d}] {status_icon} [T{res.tier}|{res.feature_id:14s}] {res.test_id} ({res.duration:.3f}s)")
                if res.status != "PASS" or self.verbose:
                    print(f"       └─ {res.message}")

        finally:
            if harness:
                print("\n🛑 Shutting down QEMU environment...")
                harness.terminate()
            server_mgr.stop()

        elapsed = time.time() - start_time
        self._print_summary(total_selected, pass_count, fail_count, elapsed)
        self._export_reports()

        return 0 if fail_count == 0 else 1

    def _print_summary(self, total: int, passed: int, failed: int, elapsed: float) -> None:
        print("\n" + "=" * 78)
        print("                        E2E TEST EXECUTION SUMMARY")
        print("=" * 78)
        print(f"  Total Executed: {total}")
        print(f"  Passed:         {passed} ({'100%' if total > 0 and passed == total else f'{(passed/total)*100:.1f}%'})")
        print(f"  Failed:         {failed}")
        print(f"  Duration:       {elapsed:.2f}s")
        print("-" * 78)

        print("  Tier Breakdown:")
        for t in [1, 2, 3, 4]:
            t_res = [r for r in self.results if r.tier == t]
            t_pass = sum(1 for r in t_res if r.status == "PASS")
            t_total = len(t_res)
            tier_names = {
                1: "Tier 1 (Category-Partition)",
                2: "Tier 2 (Boundary Value Analysis)",
                3: "Tier 3 (Pairwise Combinatorial)",
                4: "Tier 4 (Real-World Workloads)",
            }
            status_str = "✅ ALL PASS" if t_total > 0 and t_pass == t_total else f"⚠️ {t_pass}/{t_total}"
            print(f"    - {tier_names[t]:34s}: {t_pass:3d} / {t_total:3d}  [{status_str}]")

        print("=" * 78)
        if failed == 0:
            print("\n🎉 ALL E2E TEST SUITE REQUIREMENTS SATISFIED!\n")
        else:
            print(f"\n❌ TEST SUITE FAILED WITH {failed} FAILING TEST(S).\n")

    def _export_reports(self) -> None:
        json_path = os.path.join(self.output_dir, "e2e_results.json")
        data = {
            "summary": {
                "total": len(self.results),
                "passed": sum(1 for r in self.results if r.status == "PASS"),
                "failed": sum(1 for r in self.results if r.status == "FAIL"),
                "timestamp": time.time(),
            },
            "results": [r.to_dict() for r in self.results],
        }
        with open(json_path, "w") as f:
            json.dump(data, f, indent=2)
        print(f"📊 Exported JSON summary: {json_path}")

        xml_path = os.path.join(self.output_dir, "junit_results.xml")
        xml_lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<testsuites tests="{len(self.results)}" failures="{sum(1 for r in self.results if r.status == "FAIL")}">',
            f'  <testsuite name="HR-OS.Servo.Interactive.E2E" tests="{len(self.results)}">',
        ]
        for r in self.results:
            xml_lines.append(f'    <testcase classname="Tier{r.tier}.{r.feature_id}" name="{r.test_id}" time="{r.duration:.4f}">')
            if r.status == "FAIL":
                xml_lines.append(f'      <failure message="{r.message}"><![CDATA[{r.message}]]></failure>')
            xml_lines.append('    </testcase>')
        xml_lines.append('  </testsuite>')
        xml_lines.append('</testsuites>')
        with open(xml_path, "w") as f:
            f.write("\n".join(xml_lines) + "\n")
        print(f"📑 Exported JUnit XML:   {xml_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="HR-OS Persistent Interactive Servo Browser - 4-Tier E2E Master Test Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--tier", type=int, choices=[1, 2, 3, 4], help="Filter execution to specific Tier (1-4)")
    parser.add_argument("--feature", type=str, help="Filter execution to specific Feature (e.g. F1..F14)")
    parser.add_argument("--scenario", type=int, choices=[1, 2, 3, 4, 5], help="Filter to specific Tier 4 Scenario (1-5)")
    parser.add_argument("--dry-run", action="store_true", default=False, help="Run validation without booting QEMU")
    parser.add_argument("--unit-only", action="store_true", default=False, help="Alias for --dry-run")
    parser.add_argument("--skip-build", action="store_true", default=False, help="Skip rebuild of kernel and userspace")
    parser.add_argument("-v", "--verbose", action="store_true", default=False, help="Enable verbose diagnostic output")
    parser.add_argument("--output-dir", type=str, default="/tmp/hros_e2e_results", help="Directory to store results")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    dry_run = args.dry_run or args.unit_only
    runner = E2ETestRunner(
        tier_filter=args.tier,
        feature_filter=args.feature,
        scenario_filter=args.scenario,
        dry_run=dry_run,
        verbose=args.verbose,
        skip_build=args.skip_build,
        output_dir=args.output_dir,
    )
    exit_code = runner.run()
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
