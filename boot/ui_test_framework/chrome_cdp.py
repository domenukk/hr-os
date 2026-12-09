"""
Pure-Stdlib Headless Chrome DevTools Protocol (CDP) Client & Desktop Session
============================================================================
Provides a strongly-typed RFC 6455 WebSocket + Chrome DevTools Protocol client
and HeadlessDesktopSession manager for real browser DOM, layout, CSS, mouse,
and keyboard end-to-end verification of the HR-OS Desktop Shell.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import atexit
import base64
from dataclasses import dataclass
import errno
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple
import unittest
import urllib.error
import urllib.parse
import urllib.request

from .server import UITestbedServer

MOD_NONE: int = 0
MOD_ALT: int = 1
MOD_CTRL: int = 2
MOD_META: int = 4
MOD_SHIFT: int = 8

_WS_GUID: str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_DEVTOOLS_WS_RE = re.compile(r"DevTools listening on (ws://127\.0\.0\.1:(\d+)/\S+)")

_VK_MAP: Dict[str, Tuple[str, int]] = {
    "Backspace": ("Backspace", 8), "Tab": ("Tab", 9), "Enter": ("Enter", 13),
    "Shift": ("ShiftLeft", 16), "Control": ("ControlLeft", 17), "Alt": ("AltLeft", 18),
    "Escape": ("Escape", 27), " ": ("Space", 32), "PageUp": ("PageUp", 33),
    "PageDown": ("PageDown", 34), "End": ("End", 35), "Home": ("Home", 36),
    "ArrowLeft": ("ArrowLeft", 37), "ArrowUp": ("ArrowUp", 38),
    "ArrowRight": ("ArrowRight", 39), "ArrowDown": ("ArrowDown", 40),
    "Insert": ("Insert", 45), "Delete": ("Delete", 46), "Meta": ("MetaLeft", 91),
    "ScrollLock": ("ScrollLock", 145),
    **{f"F{i}": (f"F{i}", 111 + i) for i in range(1, 13)},
}

_CHAR_KEY_SPECS: Dict[str, Tuple[str, int, int]] = {
    "-": ("Minus", 189, MOD_NONE), "_": ("Minus", 189, MOD_SHIFT),
    "=": ("Equal", 187, MOD_NONE), "+": ("Equal", 187, MOD_SHIFT),
    "[": ("BracketLeft", 219, MOD_NONE), "{": ("BracketLeft", 219, MOD_SHIFT),
    "]": ("BracketRight", 221, MOD_NONE), "}": ("BracketRight", 221, MOD_SHIFT),
    "\\": ("Backslash", 220, MOD_NONE), "|": ("Backslash", 220, MOD_SHIFT),
    ";": ("Semicolon", 186, MOD_NONE), ":": ("Semicolon", 186, MOD_SHIFT),
    "'": ("Quote", 222, MOD_NONE), '"': ("Quote", 222, MOD_SHIFT),
    ",": ("Comma", 188, MOD_NONE), "<": ("Comma", 188, MOD_SHIFT),
    ".": ("Period", 190, MOD_NONE), ">": ("Period", 190, MOD_SHIFT),
    "/": ("Slash", 191, MOD_NONE), "?": ("Slash", 191, MOD_SHIFT),
    "`": ("Backquote", 192, MOD_NONE), "~": ("Backquote", 192, MOD_SHIFT),
    "!": ("Digit1", 49, MOD_SHIFT), "@": ("Digit2", 50, MOD_SHIFT),
    "#": ("Digit3", 51, MOD_SHIFT), "$": ("Digit4", 52, MOD_SHIFT),
    "%": ("Digit5", 53, MOD_SHIFT), "^": ("Digit6", 54, MOD_SHIFT),
    "&": ("Digit7", 55, MOD_SHIFT), "*": ("Digit8", 56, MOD_SHIFT),
    "(": ("Digit9", 57, MOD_SHIFT), ")": ("Digit0", 48, MOD_SHIFT),
}


_CHROME_ENV_VAR: str = "CHROME_BIN"
_CHROME_PATH_NAMES: Tuple[str, ...] = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
)
_CHROME_FALLBACK_PATHS: Tuple[str, ...] = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
)


def _resolve_chrome_binary() -> str:
    env_override = os.environ.get(_CHROME_ENV_VAR, "").strip()
    if env_override:
        resolved_env = shutil.which(env_override) or env_override
        if os.path.isfile(resolved_env) and os.access(resolved_env, os.X_OK):
            return resolved_env
        raise unittest.SkipTest(
            f"{_CHROME_ENV_VAR}={env_override!r} does not point to an executable Chrome/Chromium binary."
        )
    for name in _CHROME_PATH_NAMES:
        found = shutil.which(name)
        if found:
            return found
    for fallback in _CHROME_FALLBACK_PATHS:
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
    raise unittest.SkipTest(
        "No headless Chrome or Chromium binary found (checked CHROME_BIN, "
        "google-chrome, chromium, chromium-browser, and macOS Chrome paths)."
    )


@dataclass(frozen=True)
class DomRect:
    left: float
    top: float
    width: float
    height: float
    right: float
    bottom: float

    @property
    def center_x(self) -> float:
        return self.left + self.width / 2.0

    @property
    def center_y(self) -> float:
        return self.top + self.height / 2.0


@dataclass(frozen=True)
class WindowSnapshot:
    exists: bool
    win_id: str
    left: float
    top: float
    width: float
    height: float
    style_left: str
    style_top: str
    z_index: int
    is_active: bool
    is_minimized: bool
    is_maximized: bool
    is_snapped: bool
    has_max_class: bool
    has_snap_class: bool
    frame_bg: str
    header_bg: str
    display: str
    visibility: str
    tb_active: bool
    tb_minimized: bool
    title: str


def _as_dict(value: object) -> Dict[str, object]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> List[object]:
    return value if isinstance(value, list) else []


def _as_float(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    return default


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def _resolve_key_spec(key: str, code: str, vk: int) -> Tuple[str, int]:
    if code and vk:
        return code, vk
    if key in _VK_MAP:
        def_code, def_vk = _VK_MAP[key]
        return (code or def_code), (vk or def_vk)
    if len(key) == 1:
        if key.isalpha():
            upper = key.upper()
            return (code or f"Key{upper}"), (vk or ord(upper))
        if key.isdigit():
            return (code or f"Digit{key}"), (vk or ord(key))
        if key in _CHAR_KEY_SPECS:
            c_code, c_vk, _ = _CHAR_KEY_SPECS[key]
            return (code or c_code), (vk or c_vk)
    return (code or key), (vk or 0)


def _mouse_button_bit(button: str) -> int:
    if button == "left":
        return 1
    if button == "right":
        return 2
    if button == "middle":
        return 4
    return 0


class Rfc6455WebSocket:
    """Pure-stdlib RFC 6455 WebSocket client over loopback TCP."""

    def __init__(self, ws_url: str, timeout: float = 15.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._closed = False
        self._handshake(host, port, path)

    def _handshake(self, host: str, port: int, path: str) -> None:
        raw_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((raw_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {raw_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(req.encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket EOF during HTTP Upgrade handshake")
            buf.extend(chunk)
        header_end = buf.index(b"\r\n\r\n")
        header_text = bytes(buf[:header_end]).decode("latin-1")
        self._read_buf = bytearray(buf[header_end + 4 :])
        if "101" not in header_text.splitlines()[0]:
            raise ConnectionError(f"WebSocket Upgrade rejected: {header_text.splitlines()[0]}")
        if expected_accept not in header_text:
            raise ConnectionError("WebSocket Sec-WebSocket-Accept mismatch")

    def _recv_exact(self, length: int) -> bytes:
        while len(self._read_buf) < length:
            chunk = self._sock.recv(max(4096, length - len(self._read_buf)))
            if not chunk:
                raise ConnectionError("WebSocket closed while reading frame")
            self._read_buf.extend(chunk)
        out = bytes(self._read_buf[:length])
        del self._read_buf[:length]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed:
            raise ConnectionError("WebSocket already closed")
        header = bytearray([0x80 | (opcode & 0x0F)])
        plen = len(payload)
        if plen < 126:
            header.append(0x80 | plen)
        elif plen < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", plen))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", plen))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytearray(plen)
        for idx, b_val in enumerate(payload):
            masked[idx] = b_val ^ mask[idx & 3]
        self._sock.sendall(header + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self, timeout: Optional[float] = None) -> Optional[str]:
        if self._closed:
            return None
        prev_timeout = self._sock.gettimeout()
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            fragments = bytearray()
            while True:
                b0, b1 = self._recv_exact(2)
                fin = (b0 & 0x80) != 0
                opcode = b0 & 0x0F
                is_masked = (b1 & 0x80) != 0
                plen = b1 & 0x7F
                if plen == 126:
                    (plen,) = struct.unpack("!H", self._recv_exact(2))
                elif plen == 127:
                    (plen,) = struct.unpack("!Q", self._recv_exact(8))
                mask_key = self._recv_exact(4) if is_masked else b""
                payload = bytearray(self._recv_exact(plen))
                if is_masked:
                    for idx in range(plen):
                        payload[idx] ^= mask_key[idx & 3]
                if opcode == 0x8:
                    self._closed = True
                    return None
                if opcode == 0x9:
                    self._send_frame(0xA, bytes(payload))
                    continue
                if opcode == 0xA:
                    continue
                fragments.extend(payload)
                if fin:
                    return bytes(fragments).decode("utf-8", errors="replace")
        except TimeoutError:
            return None
        except socket.timeout:
            return None
        finally:
            if not self._closed:
                try:
                    self._sock.settimeout(prev_timeout)
                except OSError as exc:
                    sys.stderr.write(f"[CDP-WS] socket timeout restore note: {exc}\n")

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._send_frame(0x8, b"")
        except OSError as exc:
            if exc.errno not in (errno.EPIPE, errno.ECONNRESET, errno.EBADF):
                sys.stderr.write(f"[CDP-WS] close frame note: {exc}\n")
        self._closed = True
        try:
            self._sock.close()
        except OSError as exc:
            sys.stderr.write(f"[CDP-WS] socket close note: {exc}\n")


class CdpClient:
    """Strongly-typed Chrome DevTools Protocol session client."""

    def __init__(self, ws_url: str) -> None:
        self._ws = Rfc6455WebSocket(ws_url)
        self._next_id = 1
        self.uncaught_exceptions: List[str] = []
        self.http_502_errors: List[str] = []
        self.console_errors: List[str] = []
        self._event_listeners: Dict[str, List[Callable[[Dict[str, object]], None]]] = {}

    def on_event(self, method: str, callback: Callable[[Dict[str, object]], None]) -> None:
        self._event_listeners.setdefault(method, []).append(callback)

    def _handle_event(self, method: str, params: Dict[str, object]) -> None:
        if method == "Runtime.exceptionThrown":
            details = _as_dict(params.get("exceptionDetails"))
            text = str(details.get("text", "Uncaught JS exception"))
            exc_obj = _as_dict(details.get("exception"))
            desc = str(exc_obj.get("description", ""))
            self.uncaught_exceptions.append(f"{text}: {desc}".strip(": "))
        elif method == "Log.entryAdded":
            entry = _as_dict(params.get("entry"))
            level = str(entry.get("level", ""))
            text = str(entry.get("text", ""))
            url = str(entry.get("url", ""))
            if "502" in text and ("127.0.0.1" in url or "localhost" in url or not url):
                self.http_502_errors.append(f"Log 502 ({url}): {text}")
            elif level == "error" and "favicon" not in url:
                self.console_errors.append(f"{url}: {text}")
        elif method == "Network.responseReceived":
            resp = _as_dict(params.get("response"))
            status = _as_int(resp.get("status"), 200)
            url = str(resp.get("url", ""))
            if status == 502:
                self.http_502_errors.append(f"HTTP 502 on {url}")

        for listener in self._event_listeners.get(method, ()):
            listener(params)

    def call(
        self,
        method: str,
        params: Optional[Dict[str, object]] = None,
        timeout: float = 15.0,
    ) -> Dict[str, object]:
        msg_id = self._next_id
        self._next_id += 1
        payload: Dict[str, object] = {"id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._ws.send_text(json.dumps(payload))

        deadline = time.monotonic() + timeout
        while True:
            rem = max(0.05, deadline - time.monotonic())
            if time.monotonic() > deadline:
                raise TimeoutError(f"CDP command {method} (#{msg_id}) timed out after {timeout}s")
            raw = self._ws.recv_text(timeout=rem)
            if raw is None:
                continue
            msg = _as_dict(json.loads(raw))
            if "method" in msg:
                self._handle_event(str(msg["method"]), _as_dict(msg.get("params")))
                continue
            if _as_int(msg.get("id"), -1) == msg_id:
                if "error" in msg:
                    err_obj = _as_dict(msg.get("error"))
                    raise RuntimeError(f"CDP error in {method}: {err_obj.get('message', err_obj)}")
                return _as_dict(msg.get("result"))

    def drain_events(self, duration: float = 0.015) -> None:
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            raw = self._ws.recv_text(timeout=max(0.002, deadline - time.monotonic()))
            if raw is None:
                break
            msg = _as_dict(json.loads(raw))
            if "method" in msg:
                self._handle_event(str(msg["method"]), _as_dict(msg.get("params")))

    def close(self) -> None:
        self._ws.close()


_ACTIVE_SESSIONS: List["HeadlessDesktopSession"] = []


def _cleanup_all_active_sessions() -> None:
    for sess in list(_ACTIVE_SESSIONS):
        sess.close()


atexit.register(_cleanup_all_active_sessions)


class HeadlessDesktopSession:
    """Manages UITestbedServer + Headless Chrome CDP session with deterministic process reaping."""

    def __init__(
        self,
        viewport_width: int = 1024,
        viewport_height: int = 768,
        user_agent: Optional[str] = None,
        shell_url_path: str = "/desktop_shell.html",
        static_dir: Optional[str] = None,
    ) -> None:
        self.viewport_width = viewport_width
        self.viewport_height = viewport_height
        self.user_agent = user_agent
        self.shell_url_path = shell_url_path
        self.static_dir = static_dir
        self.server: Optional[UITestbedServer] = None
        self.chrome_proc: Optional[subprocess.Popen[bytes]] = None
        self.cdp: Optional[CdpClient] = None
        self.debug_port: int = 0
        self._profile_dir: Optional[str] = None
        self._closed: bool = False

    @property
    def http_port(self) -> int:
        if self.server is None:
            raise RuntimeError("UITestbedServer is not started")
        return self.server.port

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.http_port}"

    def __enter__(self) -> "HeadlessDesktopSession":
        self.start()
        return self

    def __exit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: object,
    ) -> None:
        _ = (exc_type, exc_val, exc_tb)
        self.close()

    def start(self) -> None:
        self._closed = False
        if self not in _ACTIVE_SESSIONS:
            _ACTIVE_SESSIONS.append(self)
        try:
            self.server = UITestbedServer(
                port=0,
                static_dir=self.static_dir,
                hros_persona=True,
                host="127.0.0.1",
            )
            if not self.server.start():
                raise RuntimeError("Failed to bind UITestbedServer on 127.0.0.1:0")

            chrome_bin = _resolve_chrome_binary()
            self._profile_dir = tempfile.mkdtemp(prefix="hros_cdp_profile_")
            env = os.environ.copy()
            env["DBUS_SESSION_BUS_ADDRESS"] = "/dev/null"
            cmd = [
                chrome_bin,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--no-proxy-server",
                "--disable-background-networking",
                "--disable-extensions",
                "--disable-sync",
                "--mute-audio",
                "--no-first-run",
                "--no-default-browser-check",
                f"--user-data-dir={self._profile_dir}",
                f"--window-size={self.viewport_width},{self.viewport_height}",
                "--remote-debugging-port=0",
                "about:blank",
            ]
            self.chrome_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )

            port_found = threading.Event()
            stderr_lines: List[str] = []

            def _read_stderr(pipe: object) -> None:
                if not hasattr(pipe, "readline"):
                    return
                reader = pipe
                while True:
                    line_bytes = reader.readline()
                    if not line_bytes:
                        break
                    line = (
                        line_bytes.decode("utf-8", errors="replace")
                        if isinstance(line_bytes, (bytes, bytearray))
                        else str(line_bytes)
                    )
                    stderr_lines.append(line)
                    m = _DEVTOOLS_WS_RE.search(line)
                    if m and self.debug_port == 0:
                        self.debug_port = int(m.group(2))
                        port_found.set()

            threading.Thread(
                target=_read_stderr,
                args=(self.chrome_proc.stderr,),
                daemon=True,
            ).start()

            if not port_found.wait(timeout=20.0) or self.debug_port == 0:
                tail = "".join(stderr_lines[-10:])
                raise RuntimeError(f"Chrome DevTools port did not appear within 20s:\n{tail}")

            page_ws_url = self._discover_page_ws_url(self.debug_port)
            self.cdp = CdpClient(page_ws_url)
            self.cdp.call("Page.enable")
            self.cdp.call(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": "window.__HROS_LIVE_GATEWAY__ = true;"},
            )
            self.cdp.call("Runtime.enable")
            self.cdp.call("Log.enable")
            self.cdp.call("Network.enable")
            self.cdp.call(
                "Emulation.setDeviceMetricsOverride",
                {
                    "width": self.viewport_width,
                    "height": self.viewport_height,
                    "deviceScaleFactor": 1,
                    "mobile": False,
                },
            )
            if self.user_agent is not None:
                self.cdp.call(
                    "Emulation.setUserAgentOverride",
                    {"userAgent": self.user_agent},
                )
            self.navigate_shell(self.shell_url_path)
        except BaseException:
            self.close()
            raise

    def _discover_page_ws_url(self, debug_port: int) -> str:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        list_url = f"http://127.0.0.1:{debug_port}/json/list"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with opener.open(list_url, timeout=2.0) as resp:
                    targets = _as_list(json.loads(resp.read().decode("utf-8")))
                for raw_t in targets:
                    target = _as_dict(raw_t)
                    if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
                        return str(target["webSocketDebuggerUrl"])
            except (urllib.error.URLError, OSError, ValueError) as exc:
                if time.monotonic() + 0.1 >= deadline:
                    sys.stderr.write(f"[CDP] page target discovery error: {exc}\n")
            time.sleep(0.03)
        raise RuntimeError(f"Could not find Chrome page WebSocket target on port {debug_port}")

    def navigate_shell(self, url_path: str = "/desktop_shell.html") -> None:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        full_url = url_path if url_path.startswith("http") else f"{self.base_url}{url_path}"
        self.cdp.uncaught_exceptions.clear()
        self.cdp.http_502_errors.clear()
        self.cdp.console_errors.clear()
        self.cdp.call("Page.navigate", {"url": full_url})
        self.wait_until(
            "document.readyState === 'complete' && Boolean(window.__hros_wm) && Array.isArray(window.APPS)",
            timeout=8.0,
        )

    def eval_js(self, expression: str, await_promise: bool = True) -> object:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        res = self.cdp.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": await_promise,
            },
        )
        if "exceptionDetails" in res:
            details = _as_dict(res.get("exceptionDetails"))
            exc_obj = _as_dict(details.get("exception"))
            desc = str(exc_obj.get("description") or details.get("text") or "JS evaluation error")
            raise AssertionError(f"JavaScript exception in eval_js:\n{desc}\nExpression:\n{expression}")
        result_obj = _as_dict(res.get("result"))
        if result_obj.get("type") == "undefined":
            return None
        return result_obj.get("value")

    def eval_dict(self, expression: str, await_promise: bool = True) -> Dict[str, object]:
        return _as_dict(self.eval_js(expression, await_promise=await_promise))

    def eval_str(self, expression: str, await_promise: bool = True) -> str:
        val = self.eval_js(expression, await_promise=await_promise)
        return "" if val is None else str(val)

    def eval_int(self, expression: str, await_promise: bool = True) -> int:
        return _as_int(self.eval_js(expression, await_promise=await_promise))

    def eval_bool(self, expression: str, await_promise: bool = True) -> bool:
        return bool(self.eval_js(expression, await_promise=await_promise))

    def wait_until(
        self,
        js_predicate: str,
        timeout: float = 5.0,
        poll_interval: float = 0.025,
    ) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.eval_bool(f"Boolean({js_predicate})"):
                return
            time.sleep(poll_interval)
        raise AssertionError(f"Timed out waiting ({timeout}s) for JS predicate: {js_predicate}")

    # ── Real CDP Mouse Dispatch ───────────────────────────────────────────────

    def mouse_move(
        self,
        x: float,
        y: float,
        buttons: int = 0,
        modifiers: int = 0,
    ) -> None:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        btn_name = "left" if (buttons & 1) else ("right" if (buttons & 2) else "none")
        self.cdp.call(
            "Input.dispatchMouseEvent",
            {
                "type": "mouseMoved",
                "x": float(x),
                "y": float(y),
                "button": btn_name,
                "buttons": buttons,
                "modifiers": modifiers,
            },
        )

    def mouse_down(
        self,
        x: float,
        y: float,
        button: str = "left",
        click_count: int = 1,
        modifiers: int = 0,
    ) -> None:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        btn_bit = _mouse_button_bit(button)
        self.cdp.call(
            "Input.dispatchMouseEvent",
            {
                "type": "mousePressed",
                "x": float(x),
                "y": float(y),
                "button": button,
                "buttons": btn_bit,
                "clickCount": click_count,
                "modifiers": modifiers,
            },
        )

    def mouse_up(
        self,
        x: float,
        y: float,
        button: str = "left",
        click_count: int = 1,
        modifiers: int = 0,
    ) -> None:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        self.cdp.call(
            "Input.dispatchMouseEvent",
            {
                "type": "mouseReleased",
                "x": float(x),
                "y": float(y),
                "button": button,
                "buttons": 0,
                "clickCount": click_count,
                "modifiers": modifiers,
            },
        )

    def mouse_click(
        self,
        x: float,
        y: float,
        button: str = "left",
        click_count: int = 1,
        modifiers: int = 0,
    ) -> None:
        self.mouse_move(x, y, buttons=0, modifiers=modifiers)
        for idx in range(1, max(1, click_count) + 1):
            self.mouse_down(x, y, button=button, click_count=idx, modifiers=modifiers)
            self.mouse_up(x, y, button=button, click_count=idx, modifiers=modifiers)

    def mouse_drag(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        steps: int = 6,
        button: str = "left",
        modifiers: int = 0,
    ) -> None:
        btn_bit = _mouse_button_bit(button)
        self.mouse_move(x1, y1, buttons=0, modifiers=modifiers)
        self.mouse_down(x1, y1, button=button, click_count=1, modifiers=modifiers)
        total_steps = max(1, steps)
        for step in range(1, total_steps + 1):
            frac = step / float(total_steps)
            cur_x = x1 + (x2 - x1) * frac
            cur_y = y1 + (y2 - y1) * frac
            self.mouse_move(cur_x, cur_y, buttons=btn_bit, modifiers=modifiers)
        self.mouse_up(x2, y2, button=button, click_count=1, modifiers=modifiers)

    # ── Real CDP Keyboard Dispatch ────────────────────────────────────────────

    def key_down(
        self,
        key: str,
        code: str = "",
        vk: int = 0,
        modifiers: int = 0,
        text: str = "",
    ) -> None:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        res_code, res_vk = _resolve_key_spec(key, code, vk)
        is_browser_tab_accel = (
            (modifiers & MOD_CTRL) != 0
            and (modifiers & MOD_ALT) == 0
            and res_code in ("KeyW", "KeyT", "KeyN", "KeyQ")
        )
        has_chord_mod = (modifiers & (MOD_ALT | MOD_CTRL | MOD_META)) != 0
        evt_type = (
            "keyDown"
            if (is_browser_tab_accel or (text and not has_chord_mod))
            else "rawKeyDown"
        )
        params: Dict[str, object] = {
            "type": evt_type,
            "key": key,
            "code": res_code,
            "modifiers": modifiers,
        }
        if not is_browser_tab_accel:
            params["windowsVirtualKeyCode"] = res_vk
            params["nativeVirtualKeyCode"] = res_vk
        if text and not has_chord_mod:
            params["text"] = text
            params["unmodifiedText"] = text.lower()
        self.cdp.call("Input.dispatchKeyEvent", params)

    def key_up(
        self,
        key: str,
        code: str = "",
        vk: int = 0,
        modifiers: int = 0,
    ) -> None:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        res_code, res_vk = _resolve_key_spec(key, code, vk)
        is_browser_tab_accel = (
            (modifiers & MOD_CTRL) != 0
            and (modifiers & MOD_ALT) == 0
            and res_code in ("KeyW", "KeyT", "KeyN", "KeyQ")
        )
        up_params: Dict[str, object] = {
            "type": "keyUp",
            "key": key,
            "code": res_code,
            "modifiers": modifiers,
        }
        if not is_browser_tab_accel:
            up_params["windowsVirtualKeyCode"] = res_vk
            up_params["nativeVirtualKeyCode"] = res_vk
        self.cdp.call("Input.dispatchKeyEvent", up_params)

    def key_tap(
        self,
        key: str,
        code: str = "",
        vk: int = 0,
        modifiers: int = 0,
        text: str = "",
    ) -> None:
        eff_text = text
        if not eff_text and len(key) == 1 and (modifiers & (MOD_ALT | MOD_CTRL | MOD_META)) == 0:
            eff_text = key
        self.key_down(key=key, code=code, vk=vk, modifiers=modifiers, text=eff_text)
        self.key_up(key=key, code=code, vk=vk, modifiers=modifiers)

    def type_text(self, text: str) -> None:
        for ch in text:
            if ch == "\n":
                self.key_tap("Enter", "Enter", 13)
            elif ch == "\t":
                self.key_tap("Tab", "Tab", 9)
            elif ch.isalpha():
                mods = MOD_SHIFT if ch.isupper() else MOD_NONE
                self.key_tap(ch, f"Key{ch.upper()}", ord(ch.upper()), modifiers=mods, text=ch)
            elif ch.isdigit():
                self.key_tap(ch, f"Digit{ch}", ord(ch), modifiers=MOD_NONE, text=ch)
            elif ch == " ":
                self.key_tap(" ", "Space", 32, modifiers=MOD_NONE, text=" ")
            elif ch in _CHAR_KEY_SPECS:
                c_code, c_vk, c_mod = _CHAR_KEY_SPECS[ch]
                self.key_tap(ch, c_code, c_vk, modifiers=c_mod, text=ch)
            else:
                if self.cdp is None:
                    raise RuntimeError("CDP client is not connected")
                self.cdp.call("Input.insertText", {"text": ch})

    def capture_screenshot_png(self, out_path: str) -> bytes:
        if self.cdp is None:
            raise RuntimeError("CDP client is not connected")
        res = self.cdp.call("Page.captureScreenshot", {"format": "png"})
        data = base64.b64decode(str(res.get("data", "")))
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "wb") as f:
            f.write(data)
        return data

    # ── High-Level Live DOM Geometry & Window State Helpers ───────────────────

    def _pierce_sandbox_iframe_rect(self, selector: str) -> Optional[DomRect]:
        inner_sel = selector.strip()
        if inner_sel.startswith("#win-") and " " in inner_sel:
            win_part, inner_sel = inner_sel.split(None, 1)
            scope_js = json.dumps(win_part)
        else:
            scope_js = "null"

        inner_stripped = inner_sel.strip()
        if not inner_stripped.startswith("#"):
            return None
        target_dom_id = inner_stripped[1:].strip()
        if not re.match(r"^[a-zA-Z0-9_-]{1,32}$", target_dom_id):
            return None
        dom_id_js = json.dumps(target_dom_id)

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            probe = self.eval_dict(
                f"""(() => {{
                    const root = {scope_js} ? document.querySelector({scope_js}) : document;
                    if (!root) return {{ noFrame: true }};
                    const f = root.querySelector('iframe.hr-app-sandbox-frame');
                    if (!f) return {{ noFrame: true }};
                    const fr = f.getBoundingClientRect();
                    const mw = root.querySelector('.hr-sandbox-readout-mirror');
                    if (!mw) return {{ waiting: true }};
                    const sp = mw.querySelector('[data-ctrl-mirror-id=' + {dom_id_js} + ']') ||
                               mw.querySelector('[data-guest-mirror-id=' + {dom_id_js} + ']');
                    if (!sp) return {{ waiting: true }};
                    const raw = sp.getAttribute('data-hr-rect') || '';
                    const parts = raw.split(',').map(Number);
                    if (parts.length !== 4 || parts[2] <= 0 || parts[3] <= 0) return {{ waiting: true }};
                    return {{
                        found: true,
                        left: fr.left + parts[0],
                        top: fr.top + parts[1],
                        width: parts[2],
                        height: parts[3],
                        right: fr.left + parts[0] + parts[2],
                        bottom: fr.top + parts[1] + parts[3]
                    }};
                }})()"""
            )
            if probe.get("noFrame"):
                return None
            if probe.get("found"):
                return DomRect(
                    left=_as_float(probe.get("left")),
                    top=_as_float(probe.get("top")),
                    width=_as_float(probe.get("width")),
                    height=_as_float(probe.get("height")),
                    right=_as_float(probe.get("right")),
                    bottom=_as_float(probe.get("bottom")),
                )
            time.sleep(0.025)
        return None

    def get_rect(self, selector: str) -> DomRect:
        sel_json = json.dumps(selector)
        raw = self.eval_dict(
            f"""(() => {{
                const el = document.querySelector({sel_json});
                if (!el) return {{ missing: true }};
                if (el.closest && el.closest('.hr-sandbox-readout-mirror')) return {{ missing: true }};
                const r = el.getBoundingClientRect();
                return {{
                    left: r.left,
                    top: r.top,
                    width: r.width,
                    height: r.height,
                    right: r.right,
                    bottom: r.bottom
                }};
            }})()"""
        )
        if not raw.get("missing"):
            return DomRect(
                left=_as_float(raw.get("left")),
                top=_as_float(raw.get("top")),
                width=_as_float(raw.get("width")),
                height=_as_float(raw.get("height")),
                right=_as_float(raw.get("right")),
                bottom=_as_float(raw.get("bottom")),
            )
        pierced = self._pierce_sandbox_iframe_rect(selector)
        if pierced is not None:
            return pierced
        raise AssertionError(f"DOM selector not found for get_rect: {selector}")

    def click_selector(
        self,
        selector: str,
        button: str = "left",
        click_count: int = 1,
        offset_x: Optional[float] = None,
        offset_y: Optional[float] = None,
        modifiers: int = 0,
    ) -> DomRect:
        sel_json = json.dumps(selector)
        pre_seq = self.eval_int(
            f"""(() => {{
                const direct = document.querySelector({sel_json});
                if (direct && !(direct.closest && direct.closest('.hr-sandbox-readout-mirror'))) return -1;
                const mw = document.querySelector('.hr-sandbox-readout-mirror');
                return mw ? (parseInt(mw.getAttribute('data-mirror-seq') || '0', 10) || 0) : 0;
            }})()"""
        )
        rect = self.get_rect(selector)
        tx = (rect.left + offset_x) if offset_x is not None else rect.center_x
        ty = (rect.top + offset_y) if offset_y is not None else rect.center_y
        self.mouse_click(tx, ty, button=button, click_count=click_count, modifiers=modifiers)
        if pre_seq >= 0:
            wait_end = time.monotonic() + 0.35
            while time.monotonic() < wait_end:
                cur_seq = self.eval_int(
                    "parseInt(document.querySelector('.hr-sandbox-readout-mirror')?.getAttribute('data-mirror-seq') || '0', 10) || 0"
                )
                if cur_seq > pre_seq:
                    break
                time.sleep(0.015)
        return rect

    def get_window_snapshot(self, win_id: str) -> WindowSnapshot:
        wid_json = json.dumps(win_id)
        raw = self.eval_dict(
            f"""(() => {{
                const wm = window.__hros_wm;
                const w = wm ? wm.getWindow({wid_json}) : undefined;
                if (!w || !w.element) return {{ exists: false }};
                const el = w.element;
                const r = el.getBoundingClientRect();
                const cs = window.getComputedStyle(el);
                const hdr = el.querySelector('.window-header');
                const hcs = hdr ? window.getComputedStyle(hdr) : null;
                const tb = w.taskbarButton || document.getElementById('tb-' + {wid_json});
                return {{
                    exists: true,
                    left: r.left,
                    top: r.top,
                    width: r.width,
                    height: r.height,
                    style_left: el.style.left || '',
                    style_top: el.style.top || '',
                    z_index: parseInt(el.style.zIndex || cs.zIndex || '0', 10) || w.zIndex || 0,
                    is_active: el.classList.contains('active'),
                    is_minimized: Boolean(w.isMinimized),
                    is_maximized: Boolean(w.isMaximized),
                    is_snapped: Boolean(w.isSnapped),
                    has_max_class: el.classList.contains('maximized'),
                    has_snap_class: el.classList.contains('snapped'),
                    frame_bg: cs.backgroundColor || '',
                    header_bg: hcs ? (hcs.backgroundColor || '') : '',
                    display: cs.display || '',
                    visibility: cs.visibility || '',
                    tb_active: Boolean(tb && tb.classList.contains('active')),
                    tb_minimized: Boolean(tb && tb.classList.contains('minimized')),
                    title: String(w.title || '')
                }};
            }})()"""
        )
        if not raw.get("exists"):
            return WindowSnapshot(
                False, win_id, 0.0, 0.0, 0.0, 0.0, "", "", 0,
                False, False, False, False, False, False, "", "", "", "", False, False, "",
            )
        return WindowSnapshot(
            exists=True,
            win_id=win_id,
            left=_as_float(raw.get("left")),
            top=_as_float(raw.get("top")),
            width=_as_float(raw.get("width")),
            height=_as_float(raw.get("height")),
            style_left=str(raw.get("style_left", "")),
            style_top=str(raw.get("style_top", "")),
            z_index=_as_int(raw.get("z_index")),
            is_active=bool(raw.get("is_active")),
            is_minimized=bool(raw.get("is_minimized")),
            is_maximized=bool(raw.get("is_maximized")),
            is_snapped=bool(raw.get("is_snapped")),
            has_max_class=bool(raw.get("has_max_class")),
            has_snap_class=bool(raw.get("has_snap_class")),
            frame_bg=str(raw.get("frame_bg", "")),
            header_bg=str(raw.get("header_bg", "")),
            display=str(raw.get("display", "")),
            visibility=str(raw.get("visibility", "")),
            tb_active=bool(raw.get("tb_active")),
            tb_minimized=bool(raw.get("tb_minimized")),
            title=str(raw.get("title", "")),
        )

    def reset_desktop_state(self, close_all_windows: bool = True) -> None:
        if self.cdp is not None:
            try:
                self.mouse_up(1.0, 1.0, button="left")
            except (OSError, RuntimeError, TimeoutError) as exc:
                sys.stderr.write(f"[CDP] reset mouse_up note: {exc}\n")
        close_flag = "true" if close_all_windows else "false"
        self.eval_js(
            f"""(() => {{
                const turnoff = document.getElementById('xp-turnoff-overlay');
                if (turnoff) turnoff.style.display = 'none';
                for (const id of ['xp-alttab-overlay', 'desktop-context-menu', 'desktop-context-submenu',
                                  'wm-snap-preview', 'mine-best-times-modal', 'net-details-dialog', 'xp-standby-screen', 'xp-shutdown-screen']) {{
                    document.getElementById(id)?.remove();
                }}
                const startPopup = document.getElementById('start-menu-popup');
                if (startPopup) {{ startPopup.classList.remove('open'); startPopup.style.left = '-3000px'; }}
                document.getElementById('start-menu-btn')?.classList.remove('active');
                const flyout = document.getElementById('xp-all-programs-flyout');
                if (flyout) flyout.style.left = '-3000px';
                if (window.__hros_theme && document.body.getAttribute('data-theme') !== 'cobalt-blue') {{
                    window.__hros_theme.setTheme('cobalt-blue');
                }}
                const wm = window.__hros_wm;
                if (wm && {close_flag}) {{
                    for (const w of [...wm.getOpenWindows()]) wm.closeWindow(w.id);
                }}
                if (document.activeElement && document.activeElement !== document.body && typeof document.activeElement.blur === 'function') {{
                    document.activeElement.blur();
                }}
            }})()"""
        )

    def assert_clean_diagnostics(self) -> None:
        if self.cdp is None:
            return
        self.cdp.drain_events(0.003)
        if self.cdp.uncaught_exceptions:
            raise AssertionError(
                f"Expected 0 uncaught JS exceptions, got {self.cdp.uncaught_exceptions}"
            )
        if self.cdp.http_502_errors:
            raise AssertionError(
                f"Expected 0 HTTP 502 errors, got {self.cdp.http_502_errors}"
            )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self in _ACTIVE_SESSIONS:
            _ACTIVE_SESSIONS.remove(self)

        if self.cdp is not None:
            try:
                self.cdp.call("Browser.close", timeout=1.0)
            except (OSError, RuntimeError, TimeoutError) as exc:
                sys.stderr.write(f"[CDP] Browser.close note: {exc}\n")
            try:
                self.cdp.close()
            except OSError as exc:
                sys.stderr.write(f"[CDP] client close note: {exc}\n")
            self.cdp = None

        if self.chrome_proc is not None:
            proc = self.chrome_proc
            self.chrome_proc = None
            try:
                pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                pgid = -1
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                if pgid > 0:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except ProcessLookupError as exc:
                        _ = exc
                    except OSError as exc:
                        sys.stderr.write(f"[CDP] SIGKILL process group note: {exc}\n")
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.SubprocessError as exc:
                    sys.stderr.write(f"[CDP] post-SIGKILL wait note: {exc}\n")
            else:
                if pgid > 0:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except ProcessLookupError as exc:
                        _ = exc
                    except OSError as exc:
                        sys.stderr.write(f"[CDP] childpg cleanup note: {exc}\n")
            if proc.stderr is not None:
                try:
                    proc.stderr.close()
                except OSError as exc:
                    sys.stderr.write(f"[CDP] stderr close note: {exc}\n")

        if self.server is not None:
            self.server.stop()
            self.server = None

        if self._profile_dir and os.path.isdir(self._profile_dir):
            shutil.rmtree(self._profile_dir, ignore_errors=True)
            self._profile_dir = None
