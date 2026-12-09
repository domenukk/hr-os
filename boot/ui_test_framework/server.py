"""
Embedded Multi-Route Testbed HTTP Server
=========================================
Serves static HTML/CSS/JS testbeds, dynamic REST endpoints, cookie injectors,
and records all HTTP request transactions for automated assertion.
"""
import sys
sys.dont_write_bytecode = True

import base64
import concurrent.futures
import datetime
import html
import http.server
import io
import json
import os
import platform
import re
import socket
import socketserver
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlsplit
from .kernel_sim import (
    _APP_PROCESS_TABLE,
    build_persona_kernel_status_payload as _build_persona_kernel_status_payload,
    enumerate_host_processes as _enumerate_host_processes,
    handle_kernel_pipe_op,
    handle_kernel_proc_mutation,
    parse_strict_query_int,
    read_host_cpu_info as _read_host_cpu_info,
    read_host_network_info as _read_host_network_info,
    read_host_uptime_and_memory as _read_host_uptime_and_memory,
)
from .proxy_security import (
    canonicalize_request_path as _canonicalize_request_path,
    extract_media_proxy_target,
    fetch_jsonp_target,
    fetch_media_proxy_target,
    is_allowed_public_media_url as _is_allowed_public_media_url,
    open_validated_media_stream,
)

_STATE_LOCK = threading.Lock()
_PAGE_PROXY_CACHE: Dict[str, str] = {}
_LOCAL_CORS_HOSTS: frozenset[str] = frozenset(
    {"127.0.0.1", "localhost", "10.0.2.2", "10.0.2.15", "::1"}
)
_SAFE_LOCAL_HOST_HDR_RE = re.compile(
    r"^(?:127\.0\.0\.1|localhost|10\.0\.2\.2|10\.0\.2\.15|\[::1\])(?::([1-9][0-9]{0,4}))?$",
    re.IGNORECASE,
)
_MAX_PATH_UNQUOTE_PASSES = 16
_MEDIA_PROXY_CSP = "default-src 'none'; sandbox"
_GEOCODE_CACHE: Dict[str, tuple[float, float, str, str]] = {
    "athens": (37.98, 23.73, "Athens", "GR"),
    "tokyo": (35.68, 139.76, "Tokyo", "JP"),
    "london": (51.51, -0.13, "London", "GB"),
    "new york": (40.71, -74.01, "New York", "US"),
    "san francisco": (37.77, -122.42, "San Francisco", "US"),
    "paris": (48.86, 2.35, "Paris", "FR"),
    "berlin": (52.52, 13.41, "Berlin", "DE"),
    "sydney": (-33.87, 151.21, "Sydney", "AU"),
    "zurich": (47.38, 8.54, "Zurich", "CH"),
}


class HTTPTransaction:
    """Represents a recorded HTTP transaction."""

    def __init__(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes = b"",
        timestamp: float = 0.0,
    ):
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body
        self.timestamp = timestamp or time.time()

    def __repr__(self) -> str:
        return f"HTTPTransaction({self.method} {self.path} at {self.timestamp:.2f})"


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def server_bind(self) -> None:
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError as exc:
            sys.stderr.write(f"[TESTBED] SO_REUSEPORT unavailable: {exc}\n")
        super().server_bind()


class TestbedHTTPHandler(http.server.SimpleHTTPRequestHandler):
    """Handler for static testbeds and dynamic REST API endpoints."""

    def log_message(self, format_str: str, *args: object) -> None:
        _ = (format_str, args)

    def _record_transaction(self, method: str, body: bytes = b"") -> None:
        if hasattr(self.server, "transactions"):
            with _STATE_LOCK:
                self.server.transactions.append(
                    HTTPTransaction(
                        method=method,
                        path=self.path,
                        headers=dict(self.headers),
                        body=body,
                        timestamp=time.time(),
                    )
                )

    @staticmethod
    def _has_api_semicolon_path(raw_target: str) -> bool:
        split_raw = urlsplit(raw_target or "/")
        raw_path = split_raw.path or "/"
        cur = raw_path
        for _ in range(_MAX_PATH_UNQUOTE_PASSES):
            nxt = urllib.parse.unquote(cur)
            if nxt == cur:
                break
            cur = nxt
        else:
            return True
        if ";" not in raw_path and ";" not in cur:
            return False
        stack: list[str] = []
        touched_api = False
        for raw_seg in cur.replace("\\", "/").split("/"):
            if not raw_seg:
                continue
            base_seg = raw_seg.split(";", 1)[0].lower()
            if not base_seg or base_seg == ".":
                continue
            if base_seg == "..":
                if stack:
                    stack.pop()
            else:
                stack.append(base_seg)
            if stack and stack[0] == "api":
                touched_api = True
        norm_cur = _canonicalize_request_path(cur)
        return touched_api or norm_cur == "/api" or norm_cur.startswith(("/api/", "/api;"))

    def _normalize_path(self) -> str:
        raw_target = self.path or "/"
        self._blocked_api_semicolon: bool = self._has_api_semicolon_path(raw_target)
        parsed = urlsplit(raw_target)
        norm_path = _canonicalize_request_path(parsed.path or "/")
        self.path = f"{norm_path}?{parsed.query}" if parsed.query else norm_path
        return self.path

    def _reject_api_semicolon(self) -> None:
        self._send_json(
            400,
            {"error": "RFC 3986 semicolon path parameters forbidden on /api/* endpoints"},
            local_cors=False,
        )

    def _is_trusted_local_host_header(self, strict_port: bool = False) -> bool:
        all_hosts = self.headers.get_all("Host") or []
        if len(all_hosts) > 1:
            return False
        raw_hdr = (all_hosts[0] if all_hosts else "").strip()
        if not raw_hdr:
            return getattr(self, "request_version", "HTTP/1.1") != "HTTP/1.1"
        if "," in raw_hdr or "@" in raw_hdr or "\\" in raw_hdr:
            return False
        m = _SAFE_LOCAL_HOST_HDR_RE.match(raw_hdr)
        if not m:
            return False
        port_grp = m.group(1)
        if port_grp is not None:
            port_num = int(port_grp, 10)
            if not (1 <= port_num <= 65535):
                return False
            if strict_port:
                srv_port = int(self.server.server_address[1])
                if port_num not in (srv_port, 18080):
                    return False
        elif strict_port:
            srv_port = int(self.server.server_address[1])
            if 80 not in (srv_port, 18080):
                return False
        return True

    def _resolve_safe_local_host_header(self) -> str:
        srv_port = int(self.server.server_address[1])
        raw_hdr = (self.headers.get("Host") or "").strip()
        m = _SAFE_LOCAL_HOST_HDR_RE.match(raw_hdr)
        if m:
            port_grp = m.group(1)
            if port_grp is not None:
                port_num = int(port_grp, 10)
                if 1 <= port_num <= 65535:
                    return raw_hdr
            else:
                return f"{raw_hdr}:{srv_port}"
        return f"127.0.0.1:{srv_port}"

    def _maybe_send_local_cors_header(self) -> None:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin or origin.lower() == "null":
            return
        parsed = urlsplit(origin)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme in ("http", "https") and host in _LOCAL_CORS_HOSTS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")

    def _send_json(self, status: int, data: object, local_cors: bool = True) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if local_cors:
            self._maybe_send_local_cors_header()
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _reject_method_not_allowed(self, allow_methods: str) -> None:
        payload = json.dumps({"error": "Method Not Allowed", "allow": allow_methods}).encode("utf-8")
        self.send_response(405)
        self.send_header("Allow", allow_methods)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _is_trusted_origin_or_referer_url(self, raw_val: str, strict_port: bool) -> bool:
        try:
            parsed = urlsplit(raw_val)
            port_num = parsed.port
        except ValueError:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme not in ("http", "https") or host not in _LOCAL_CORS_HOSTS:
            return False
        if strict_port:
            srv_port = int(self.server.server_address[1])
            eff_port = port_num if port_num is not None else (443 if parsed.scheme == "https" else 80)
            if eff_port not in (srv_port, 18080):
                return False
        return True

    def _is_trusted_kernel_origin(self, strict_state_change: bool = False) -> bool:
        if not self._is_trusted_local_host_header(strict_port=strict_state_change):
            return False

        sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            return False
        if strict_state_change:
            if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
                return False
            sec_fetch_mode = (self.headers.get("Sec-Fetch-Mode") or "").strip().lower()
            if sec_fetch_mode in ("no-cors", "navigate", "nested-navigate"):
                return False

        origin = (self.headers.get("Origin") or "").strip()
        referer = (self.headers.get("Referer") or "").strip()
        if origin:
            if origin.lower() == "null":
                return False
            if origin != "about:desktop" and not self._is_trusted_origin_or_referer_url(
                origin, strict_state_change
            ):
                return False
            if strict_state_change and referer:
                if referer.lower() == "null":
                    return False
                if referer != "about:desktop" and not self._is_trusted_origin_or_referer_url(
                    referer, strict_state_change
                ):
                    return False
            return True

        if sec_fetch_site == "same-site":
            return False

        if referer:
            if referer.lower() == "null":
                return False
            if referer == "about:desktop":
                return True
            return self._is_trusted_origin_or_referer_url(referer, strict_state_change)

        return True

    def _require_trusted_kernel_origin(self, strict_state_change: bool = False) -> bool:
        if not self._is_trusted_kernel_origin(strict_state_change=strict_state_change):
            self._send_json(
                403,
                {"error": "Forbidden cross-origin, sandboxed, or foreign-Host request"},
                local_cors=False,
            )
            return False
        return True

    def _handle_api_kernel_audio(self, is_mutation: bool = False) -> None:
        if not self._require_trusted_kernel_origin(strict_state_change=is_mutation):
            return
        self._send_json(200, {"status": "ok"})

    def _handle_api_kernel_pipe(self, body: bytes = b"", is_mutation: bool = False) -> None:
        if not self._require_trusted_kernel_origin(strict_state_change=is_mutation):
            return
        qs = parse_qs(urlsplit(self.path).query)
        try:
            resp = handle_kernel_pipe_op(qs, body)
        except ValueError as exc:
            self._send_json(400, {"error": f"Invalid pipe parameter: {exc}"})
            return
        self._send_json(200, resp)

    def do_GET(self) -> None:
        self._normalize_path()
        self._record_transaction("GET")
        if self._blocked_api_semicolon:
            self._reject_api_semicolon()
            return

        if self.path.startswith("/favicon.ico"):
            self._handle_favicon()
        elif self.path.startswith("/api/jsonp_fetch"):
            self._handle_api_jsonp_fetch()
        elif self.path.startswith("/api/wasm/hr_frontend.wasm"):
            self._handle_api_wasm_compiler()
        elif self.path.startswith("/api/wasm/hr_frontend.b64"):
            self._handle_api_wasm_compiler_b64()
        elif self.path.startswith("/desktop_shell.html"):
            self._handle_desktop_shell_html()
        elif self.path.startswith("/api/kernel/pipe"):
            pipe_qs = parse_qs(urlsplit(self.path).query)
            pipe_op = (pipe_qs.get("op", [""])[0] or "").strip().lower()
            self._handle_api_kernel_pipe(is_mutation=(pipe_op != "read"))
        elif self.path.startswith("/api/kernel/audio"):
            self._handle_api_kernel_audio(is_mutation=bool(urlsplit(self.path).query))
        elif self.path.startswith("/api/kernel/proc/"):
            if not self._require_trusted_kernel_origin(strict_state_change=True):
                return
            self._handle_api_kernel_proc()
        elif (
            self.path.startswith("/api/kernel/status")
            or self.path.startswith("/api/kernel/processes")
            or self.path.startswith("/api/telemetry")
            or self.path.startswith("/api/status")
        ):
            self._handle_api_kernel_status()
        elif self.path.startswith("/api/apps/upload"):
            if not self._require_trusted_kernel_origin():
                return
            self._reject_method_not_allowed("POST")
        elif self.path.startswith("/api/apps"):
            self._handle_api_apps_list()
        elif self.path.startswith("/api/weather"):
            self._handle_api_weather()
        elif self.path.startswith("/api/page_proxy"):
            self._handle_api_page_proxy()
        elif self.path.startswith(("/api/media_proxy", "/api/wiki_proxy")):
            self._handle_api_media_proxy()
        elif self.path.startswith("/api/ime"):
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        elif self.path.startswith("/api/clipboard"):
            payload = b'{"text":""}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)
        elif self.path.startswith("/api/echo"):
            self._handle_api_echo()
        elif self.path.startswith("/api/cookie_set"):
            self._handle_api_cookie_set()
        elif self.path.startswith("/api/cookie_read"):
            self._handle_api_cookie_read()
        elif self.path.startswith("/api/time"):
            self._handle_api_time()
        elif self.path.startswith("/api/chunked"):
            self._handle_api_chunked()
        elif self.path.startswith("/api/"):
            self._send_json(404, {"error": "Unknown API endpoint"}, local_cors=False)
        elif self.path in ("/", "/index.html", "/tools", "/tools.html"):
            self.path = "/tools.html"
            super().do_GET()
        elif (
            self.path.startswith("/test_pages/")
            and not os.path.isdir(os.path.join(self.directory, "test_pages"))
        ):
            self.path = self.path[len("/test_pages"):]
            super().do_GET()
        else:
            super().do_GET()

    def _read_bounded_request_body(self, method: str) -> Optional[bytes]:
        raw_cl = (self.headers.get("Content-Length") or "0").strip()
        try:
            content_length = max(0, min(32 * 1024 * 1024, int(raw_cl, 10)))
        except ValueError:
            self._record_transaction(method, body=b"")
            self._send_json(400, {"error": "Invalid Content-Length header"}, local_cors=False)
            return None
        body = self.rfile.read(content_length) if content_length > 0 else b""
        self._record_transaction(method, body=body)
        return body

    def do_POST(self) -> None:
        self._normalize_path()
        body = self._read_bounded_request_body("POST")
        if body is None:
            return
        if self._blocked_api_semicolon:
            self._reject_api_semicolon()
            return

        if self.path.startswith("/api/submit"):
            self._handle_api_submit(body)
        elif self.path.startswith("/api/kernel/pipe"):
            self._handle_api_kernel_pipe(body, is_mutation=True)
        elif self.path.startswith("/api/kernel/audio"):
            self._handle_api_kernel_audio(is_mutation=True)
        elif self.path.startswith("/api/kernel/proc/"):
            if not self._require_trusted_kernel_origin(strict_state_change=True):
                return
            self._handle_api_kernel_proc()
        elif self.path == "/api/kernel" or self.path.startswith("/api/kernel/"):
            if not self._require_trusted_kernel_origin(strict_state_change=True):
                return
            self._reject_method_not_allowed("GET")
        elif self.path.startswith("/api/apps/upload"):
            self._handle_api_apps_upload(body)
        elif self.path == "/api/apps" or self.path.startswith("/api/apps/"):
            if not self._require_trusted_kernel_origin(strict_state_change=True):
                return
            self._reject_method_not_allowed("GET")
        elif self.path.startswith("/api/ime"):
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        elif self.path.startswith("/api/clipboard"):
            payload = b'{"text":""}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)
        elif self.path.startswith("/api/echo"):
            self._handle_api_echo_post(body)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps({"status": "received", "bytes": len(body)}).encode("utf-8")
            )

    def _handle_state_changing_put_or_delete(self, method: str) -> None:
        self._normalize_path()
        body = self._read_bounded_request_body(method)
        if body is None:
            return
        if self._blocked_api_semicolon:
            self._reject_api_semicolon()
            return
        if (
            self.path == "/api/kernel"
            or self.path.startswith("/api/kernel/")
            or self.path.startswith("/api/apps/upload")
            or self.path == "/api/apps"
            or self.path.startswith("/api/apps/")
        ):
            if not self._require_trusted_kernel_origin(strict_state_change=True):
                return
            allow = "POST" if self.path.startswith("/api/apps/upload") else "GET, POST"
            self._reject_method_not_allowed(allow)
            return
        self._reject_method_not_allowed("GET, POST")

    def do_PUT(self) -> None:
        self._handle_state_changing_put_or_delete("PUT")

    def do_DELETE(self) -> None:
        self._handle_state_changing_put_or_delete("DELETE")

    # ── Dynamic API Handlers ──────────────────────────────────────────────────

    def _handle_api_jsonp_fetch(self) -> None:
        if not self._require_trusted_kernel_origin():
            return
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        raw_url = qs.get("url", [""])[0].strip()
        cb = re.sub(r"[^A-Za-z0-9_$]", "", qs.get("cb", ["__hros_jsonp_0"])[0]) or "__hros_jsonp_0"
        port = int(self.server.server_address[1])
        status, body_text = fetch_jsonp_target(raw_url, port, timeout=12.0)
        js = f"window[{json.dumps(cb)}] && window[{json.dumps(cb)}]({json.dumps({'status': status, 'body': body_text})});\n"
        payload = js.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._maybe_send_local_cors_header()
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _should_swap_thumb_bgr(self, qs: Dict[str, List[str]]) -> bool:
        raw_bgr = (qs.get("bgr", [""])[0] or "").strip().lower()
        if raw_bgr in ("1", "true"):
            return True
        if raw_bgr in ("0", "false"):
            return False
        ua = (self.headers.get("User-Agent") or "").strip()
        if "HR-OS-JSONP" in ua:
            return True
        if "Servo/" in ua and not any(tok in ua for tok in ("Chrome/", "Firefox/", "Edg/")):
            return True
        return False

    def _handle_api_page_proxy(self) -> None:
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        target_url = (qs.get("url", [""])[0] or "").strip()
        if not target_url:
            slug = (qs.get("page", ["index"])[0] or "index").strip()
            target_url = f"https://docs.example.org/{urllib.parse.quote(slug)}"

        try:
            max_thumb_w = parse_strict_query_int(qs, "max_w", 320, min_val=16, max_val=2048)
        except ValueError as exc:
            self._send_json(400, {"error": f"Invalid max_w parameter: {exc}"})
            return

        use_servo_bgr = self._should_swap_thumb_bgr(qs)
        cache_key = f"{target_url}#bgr" if use_servo_bgr else target_url
        safe_host = self._resolve_safe_local_host_header()
        rel_proxy_prefix = "/api/media_proxy?url=https://"
        abs_proxy_prefix = f"http://{safe_host}{rel_proxy_prefix}"
        with _STATE_LOCK:
            cached_rel = _PAGE_PROXY_CACHE.get(cache_key)
        if cached_rel is not None:
            out_html = cached_rel.replace(f'"{rel_proxy_prefix}', f'"{abs_proxy_prefix}')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._maybe_send_local_cors_header()
            self.end_headers()
            self.wfile.write(out_html.encode("utf-8"))
            return

        try:
            _, page_bytes = open_validated_media_stream(target_url, timeout=8.0)
            raw_html = page_bytes.decode("utf-8", errors="replace")

            img_tag_matches = list(
                re.finditer(
                    r'<img\b[^>]*?\bsrc="(?:https?:)?//([^"]+\.(?:jpg|jpeg|png|webp|svg)[^"]*)"[^>]*>',
                    raw_html,
                    re.IGNORECASE,
                )
            )
            thumb_specs: List[tuple[str, int]] = []
            for m in img_tag_matches[:32]:
                tag_str = m.group(0)
                img_path = m.group(1)
                w_m = re.search(r'\bwidth="(\d+)"', tag_str)
                req_w = int(w_m.group(1)) if w_m else max_thumb_w
                thumb_specs.append((img_path, max(16, min(max_thumb_w, req_w))))

            def _fetch_one_thumb(spec: tuple[str, int]) -> tuple[str, str]:
                img_path, max_dim = spec
                img_url = f"https://{html.unescape(img_path)}"
                try:
                    from .png_stdlib import convert_thumb_png_bytes

                    _, idata = open_validated_media_stream(img_url, timeout=3.5)
                    png_bytes = convert_thumb_png_bytes(idata, max_dim, use_servo_bgr)
                    b64 = base64.b64encode(png_bytes).decode("ascii")
                    return (img_path, f"data:image/png;base64,{b64}")
                except Exception as thumb_err:
                    err_str = str(thumb_err)
                    if os.environ.get("HROS_VERBOSE_TESTBED") == "1" or "HTTP Error 403" not in err_str:
                        sys.stderr.write(f"[TESTBED] Thumb proxy fallback ({img_path[:48]}): {thumb_err}\n")
                    return (img_path, f"{rel_proxy_prefix}{img_path}")

            if thumb_specs:
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    for img_path, repl_src in pool.map(_fetch_one_thumb, thumb_specs):
                        pattern = f'src="(?:https?:)?//{re.escape(img_path)}"'
                        raw_html = re.sub(pattern, f'src="{repl_src}"', raw_html)

            raw_html = re.sub(r'src="(?:https?:)?//([^"]+)"', rf'src="{rel_proxy_prefix}\1"', raw_html)
            raw_html = re.sub(
                r'href="(?:https?:)?//([^"]+)"', rf'href="{rel_proxy_prefix}\1"', raw_html
            )
            raw_html = re.sub(r'srcset="[^"]*"', "", raw_html)
            raw_html = re.sub(r'\s+loading="lazy"', "", raw_html)
            raw_html = re.sub(r'\s+decoding="async"', "", raw_html)
            raw_html = re.sub(r"<(?:link|base|meta)\b[^>]*/?>", "", raw_html, flags=re.IGNORECASE)

            with _STATE_LOCK:
                _PAGE_PROXY_CACHE[cache_key] = raw_html
            out_html = raw_html.replace(f'"{rel_proxy_prefix}', f'"{abs_proxy_prefix}')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._maybe_send_local_cors_header()
            self.end_headers()
            self.wfile.write(out_html.encode("utf-8"))
        except Exception as e:
            self.send_response(502)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._maybe_send_local_cors_header()
            self.end_headers()
            safe_target = html.escape(target_url, quote=True)
            safe_err = html.escape(str(e), quote=True)
            err_html = (
                "<div style='padding:20px;font-family:sans-serif;'>"
                f"<h2>Failed to fetch page '{safe_target}'</h2>"
                f"<p>Error: {safe_err}</p></div>"
            )
            self.wfile.write(err_html.encode("utf-8"))

    def _handle_api_media_proxy(self) -> None:
        parsed = urlsplit(self.path)
        target_url = extract_media_proxy_target(parsed.query)
        if not target_url or not _is_allowed_public_media_url(target_url):
            self.send_response(400 if not target_url else 403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Security-Policy", _MEDIA_PROXY_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if target_url:
                self.wfile.write(b"403 Forbidden: Media proxy restricted to public external hosts")
            return
        try:
            content_type, data = fetch_media_proxy_target(target_url, timeout=8.0)
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Security-Policy", _MEDIA_PROXY_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self._maybe_send_local_cors_header()
            self.end_headers()
            self.wfile.write(data)
        except PermissionError:
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Security-Policy", _MEDIA_PROXY_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"403 Forbidden: Media proxy restricted to public external hosts")
        except Exception as exc:
            sys.stderr.write(f"[TESTBED] Media proxy upstream error: {exc}\n")
            self.send_response(502)
            self.send_header("Content-Security-Policy", _MEDIA_PROXY_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

    def _resolve_city_coordinates(self, city_query: str) -> tuple[float, float, str, str]:
        key = city_query.strip().lower()
        with _STATE_LOCK:
            cached_geo = _GEOCODE_CACHE.get(key)
        if cached_geo is not None:
            return cached_geo
        try:
            geo_url = (
                "https://geocoding-api.open-meteo.com/v1/search?"
                f"name={urllib.parse.quote(city_query.strip())}&count=1&language=en&format=json"
            )
            req = urllib.request.Request(geo_url, headers={"User-Agent": "HR-OS-Weather/1.0"})
            with urllib.request.urlopen(req, timeout=3.5) as resp:
                geo_data = json.loads(resp.read().decode("utf-8"))
            results = geo_data.get("results") or []
            if results:
                first = results[0]
                resolved = (
                    round(float(first.get("latitude", 0.0)), 4),
                    round(float(first.get("longitude", 0.0)), 4),
                    str(first.get("name", city_query.title())),
                    str(first.get("country_code", "")).upper() or "UN",
                )
                with _STATE_LOCK:
                    _GEOCODE_CACHE[key] = resolved
                return resolved
        except Exception as err:
            print(f"[UITestbedServer] Geocoding lookup failed for '{city_query}': {err}")
        return _GEOCODE_CACHE["athens"]

    def _handle_api_weather(self) -> None:
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        city_query = qs.get("city", ["Athens"])[0]
        lat, lon, city_name, country = self._resolve_city_coordinates(city_query)

        def code_to_cond(code: int) -> tuple[str, str]:
            if code == 0:
                return "Sunny / Clear", "sun"
            if code in (1, 2):
                return "Partly Cloudy", "partly_cloudy"
            if code == 3:
                return "Overcast", "cloudy"
            if code in (45, 48):
                return "Foggy", "fog"
            if code in (51, 53, 55, 61, 63, 65, 80, 81, 82):
                return "Rain Showers", "rain"
            if code in (71, 73, 75, 85, 86):
                return "Snow Showers", "rain"
            if code in (95, 96, 99):
                return "Thunderstorm", "rain"
            return "Clear", "sun"

        try:
            api_url = (
                f"https://api.open-meteo.com/v1/forecast?"
                f"latitude={lat}&longitude={lon}&current=temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m,surface_pressure&daily=weather_code,temperature_2m_max,temperature_2m_min&timezone=auto"
            )
            req = urllib.request.Request(api_url, headers={"User-Agent": "HR-OS-Weather/1.0"})
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            cur, daily = data.get("current", {}), data.get("daily", {})
            temp_c = round(float(cur.get("temperature_2m", 20.0)), 1)
            temp_f = round(temp_c * 9.0 / 5.0 + 32.0, 1)
            humidity = int(cur.get("relative_humidity_2m", 50))
            pressure = round(float(cur.get("surface_pressure", 1013.0)), 0)
            wind_speed = round(float(cur.get("wind_speed_10m", 12.0)), 1)
            cond_text, icon_code = code_to_cond(int(cur.get("weather_code", 0)))

            days_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            forecast = []
            daily_times, daily_codes = daily.get("time", []), daily.get("weather_code", [])
            daily_max, daily_min = daily.get("temperature_2m_max", []), daily.get("temperature_2m_min", [])
            for i in range(min(5, len(daily_times))):
                try:
                    day_str = days_names[datetime.date.fromisoformat(daily_times[i]).weekday()]
                except Exception:
                    day_str = f"Day {i + 1}"
                _, f_icon = code_to_cond(int(daily_codes[i]) if i < len(daily_codes) else 0)
                h_c = round(float(daily_max[i]), 1) if i < len(daily_max) else temp_c + 2
                l_c = round(float(daily_min[i]), 1) if i < len(daily_min) else temp_c - 5
                forecast.append({"day": day_str, "cond": f_icon, "high": h_c, "low": l_c})

            self._send_json(200, {
                "name": city_name, "country": country, "tempC": temp_c, "tempF": temp_f,
                "condition": cond_text, "iconCode": icon_code, "humidity": humidity,
                "pressure": int(pressure), "windSpeed": f"{wind_speed} km/h",
                "uvIndex": "5 (Moderate)", "aqi": 25,
                "highC": forecast[0]["high"] if forecast else temp_c + 2,
                "lowC": forecast[0]["low"] if forecast else temp_c - 5,
                "forecast": forecast,
            })
        except Exception as e:
            self._send_json(500, {"error": str(e)})

    def _handle_api_echo(self) -> None:
        self._send_json(200, {
            "status": "success", "endpoint": "echo", "path": self.path, "headers": dict(self.headers),
        })

    def _handle_api_echo_post(self, body: bytes) -> None:
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception:
            payload = {"raw": body.decode("utf-8", errors="ignore")}
        self._send_json(200, {"status": "success", "endpoint": "echo_post", "received_json": payload})

    def _handle_api_cookie_set(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "session_token=hros_servo_secure_992; Path=/; HttpOnly")
        self.send_header("Set-Cookie", "user_theme=dark; Path=/")
        self.end_headers()
        self.wfile.write(json.dumps({"status": "cookies_set"}).encode("utf-8"))

    def _handle_api_cookie_read(self) -> None:
        self._send_json(200, {"received_cookie": self.headers.get("Cookie", "")}, local_cors=False)

    def _handle_api_time(self) -> None:
        self._send_json(200, {"server_time": time.time(), "platform": "HR-OS"}, local_cors=False)

    def _handle_favicon(self) -> None:
        svg_icon = (
            b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">'
            b'<rect x="1" y="1" width="6" height="6" fill="#38bdf8"/>'
            b'<rect x="9" y="1" width="6" height="6" fill="#a78bfa"/>'
            b'<rect x="1" y="9" width="6" height="6" fill="#4ade80"/>'
            b'<rect x="9" y="9" width="6" height="6" fill="#facc15"/>'
            b"</svg>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "image/svg+xml")
        self.send_header("Content-Length", str(len(svg_icon)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(svg_icon)

    def _resolve_hr_frontend_wasm_path(self) -> str:
        boot_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        repo_root = os.path.dirname(boot_dir)
        hr_lang_root = os.environ.get("HR_LANG_ROOT", "").strip()
        if not hr_lang_root:
            hr_lang_root = os.path.abspath(os.path.join(repo_root, "..", "hr-lang"))
        return os.path.join(
            hr_lang_root,
            "hr-frontend",
            "target",
            "wasm32-unknown-unknown",
            "release",
            "hr_frontend.wasm",
        )

    def _handle_api_wasm_compiler(self) -> None:
        wasm_path = self._resolve_hr_frontend_wasm_path()
        if not os.path.isfile(wasm_path):
            self.send_response(404)
            self.end_headers()
            return
        with open(wasm_path, "rb") as f:
            payload = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/wasm")
        self.send_header("Content-Length", str(len(payload)))
        self._maybe_send_local_cors_header()
        self.end_headers()
        self.wfile.write(payload)

    def _handle_api_wasm_compiler_b64(self) -> None:
        wasm_path = self._resolve_hr_frontend_wasm_path()
        if not os.path.isfile(wasm_path):
            self.send_response(404)
            self.end_headers()
            return
        with open(wasm_path, "rb") as f:
            b64_payload = base64.b64encode(f.read())
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(b64_payload)))
        self._maybe_send_local_cors_header()
        self.end_headers()
        self.wfile.write(b64_payload)

    def _handle_desktop_shell_html(self) -> None:
        boot_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        shell_path = os.path.join(boot_dir, "desktop_shell.html")
        if not os.path.isfile(shell_path):
            self.send_response(404)
            self.end_headers()
            return
        with open(shell_path, "rb") as f:
            payload = f.read()
        raw_host_hdr = (self.headers.get("Host") or "").strip()
        if raw_host_hdr and _SAFE_LOCAL_HOST_HDR_RE.match(raw_host_hdr) and not raw_host_hdr.startswith("10.0.2.2"):
            safe_host = self._resolve_safe_local_host_header()
            target_origin = f"http://{safe_host}".encode("utf-8")
            for legacy_origin in (
                b"http://10.0.2.2:18080",
                b"http://127.0.0.1:18080",
                b"http://localhost:18080",
            ):
                payload = payload.replace(legacy_origin, target_origin)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self._maybe_send_local_cors_header()
        self.end_headers()
        self.wfile.write(payload)

    def _handle_api_apps_list(self) -> None:
        if not self._require_trusted_kernel_origin():
            return
        boot_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        shared_dir = os.path.join(boot_dir, "shared_apps")
        usb_dir = os.path.join(boot_dir, "usb_files")
        exfat_dir = os.path.join(boot_dir, "exfat_apps")
        os.makedirs(shared_dir, exist_ok=True)
        os.makedirs(usb_dir, exist_ok=True)
        apps = []
        seen = set()
        for folder, source_label in ((shared_dir, "hub"), (usb_dir, "usb"), (exfat_dir, "exfat")):
            if not os.path.isdir(folder):
                continue
            for fn in sorted(os.listdir(folder)):
                if fn.endswith(".hrapp") and fn not in seen:
                    seen.add(fn)
                    full = os.path.join(folder, fn)
                    apps.append(
                        {"name": fn, "source": source_label, "size": os.path.getsize(full)}
                    )
        self._send_json(200, {"status": "ok", "apps": apps})

    def _handle_api_apps_upload(self, body: bytes) -> None:
        if not self._require_trusted_kernel_origin(strict_state_change=True):
            return
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        raw_name = qs.get("name", ["hr_counter.hrapp"])[0]
        clean_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", os.path.basename(raw_name))
        if not clean_name.endswith(".hrapp"):
            clean_name += ".hrapp"
        sig = qs.get("sig", ["hrsig-verified"])[0]
        target = qs.get("target", ["hub"])[0]

        boot_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        shared_dir = os.path.join(boot_dir, "shared_apps")
        usb_dir = os.path.join(boot_dir, "usb_files")
        os.makedirs(shared_dir, exist_ok=True)
        os.makedirs(usb_dir, exist_ok=True)

        payload_bytes = body
        if not payload_bytes:
            exfat_cand = os.path.join(boot_dir, "exfat_apps", clean_name)
            if os.path.isfile(exfat_cand):
                with open(exfat_cand, "rb") as f:
                    payload_bytes = f.read()
            else:
                stem_token = re.sub(r"[^a-zA-Z0-9_-]", "_", clean_name.replace(".hrapp", ""))[:48] or "custom"
                payload_bytes = json.dumps({
                    "manifest": {"id": f"app-{stem_token}", "name": clean_name, "width": 460, "height": 360},
                    "shareMetadata": {"signature": sig, "target": target},
                }).encode("utf-8")

        with _STATE_LOCK:
            for dest_p in (os.path.join(shared_dir, clean_name), os.path.join(usb_dir, clean_name)):
                with open(dest_p, "wb") as f:
                    f.write(payload_bytes)

        self._send_json(200, {
            "status": "uploaded", "name": clean_name, "bytes": len(payload_bytes),
            "signature": sig, "target": target,
            "hub_path": f"/shared_apps/{clean_name}", "usb_path": f"/mnt/usb/{clean_name}",
        })

    def _handle_api_kernel_proc(self) -> None:
        if not self._require_trusted_kernel_origin(strict_state_change=True):
            return
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        route = parsed.path[len("/api/kernel/proc/") :]
        try:
            handle_kernel_proc_mutation(route, qs)
        except ValueError as exc:
            self._send_json(400, {"error": f"Invalid process parameter: {exc}"})
            return
        self._handle_api_kernel_status()

    def _handle_api_kernel_status(self) -> None:
        if not self._require_trusted_kernel_origin():
            return
        uname = platform.uname()
        is_public_telemetry = self.path.startswith("/api/telemetry") or self.path.startswith(
            "/api/status"
        )
        hros_persona = bool(getattr(self.server, "hros_persona", True))
        clean_ver = re.sub(r"^(\d+\.\d+(?:\.\d+)?).*", r"\1-hros-x86_64", uname.release)
        with _STATE_LOCK:
            tx_cnt = len(getattr(self.server, "transactions", []))
        srv_start = float(getattr(self.server, "start_time", time.time() - 42.0))
        session_sec = max(12, int(time.time() - srv_start) + 180)

        if is_public_telemetry:
            data: Dict[str, object] = {
                "status": "ok", "os_name": "HR-OS", "os_version": clean_ver,
                "os_edition": "SMP PREEMPT_DYNAMIC x86_64 Microkernel", "arch": "x86_64",
                "hostname": "hros-workstation", "username": "CosmoPilot",
                "cpu_model": "x86_64 SMP Processor (4-Core AVX2)", "cpu_vendor": "GenuineIntel",
                "cpu_cores": 4, "arena_used_bytes": 33554432, "arena_total_bytes": 536870912,
                "ticks": session_sec * 100,
            }
        elif hros_persona:
            data = _build_persona_kernel_status_payload(session_sec, max(4, tx_cnt))
        else:
            uptime_f, ticks, arena_total, arena_used = _read_host_uptime_and_memory()
            alloc_calls, cpu_usage, cpu_model, cpu_vendor, cpu_cores, cpu_features = _read_host_cpu_info()
            data = {
                "arena_used_bytes": arena_used, "arena_total_bytes": arena_total,
                "alloc_calls": alloc_calls, "ticks": ticks, "cpu_usage": cpu_usage,
                "cpu_model": cpu_model, "cpu_vendor": cpu_vendor, "cpu_cores": cpu_cores,
                "cpu_features": cpu_features, "arch": uname.machine, "os_name": uname.system,
                "os_version": uname.release, "os_edition": uname.version,
                "hostname": "hros-workstation", "username": "CosmoPilot",
                "page_size": os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096,
                **_read_host_network_info(),
                "processes": _enumerate_host_processes(uptime_f),
            }
        self._send_json(200, data)

    def _handle_api_chunked(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        chunks = [
            b"Chunk1: HR-OS ",
            b"Chunk2: Servo Web Engine ",
            b"Chunk3: Standards Verified!\n",
        ]
        for c in chunks:
            self.wfile.write(f"{len(c):X}\r\n".encode("utf-8"))
            self.wfile.write(c)
            self.wfile.write(b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def _handle_api_submit(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        resp_html = f"""<!DOCTYPE html>
<html>
<head><title>Form Submitted</title></head>
<body style="background:#0f172a;color:#38bdf8;font-family:sans-serif;padding:30px;">
  <h1>Submission Accepted!</h1>
  <div style="background:#1e293b;padding:20px;border:2px solid #22c55e;border-radius:8px;">
    <p id="submit-result">SUBMIT_SUCCESS: Received {len(body)} bytes</p>
  </div>
</body>
</html>"""
        self.wfile.write(resp_html.encode("utf-8"))


class UITestbedServer:
    """Embedded HTTP server instance for UI testbeds."""

    def __init__(
        self,
        port: int = 18080,
        static_dir: Optional[str] = None,
        hros_persona: bool = True,
        host: str = "127.0.0.1",
    ):
        self.host = host
        self.port = port
        self.hros_persona = hros_persona
        self.static_dir = static_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test_pages"
        )
        self.httpd: Optional[ReusableTCPServer] = None
        self.thread: Optional[threading.Thread] = None
        self.transactions: List[HTTPTransaction] = []
        self._stopped: bool = False

    def start(self, retries: int = 10) -> bool:
        """Starts the HTTP server on target port with clean bind retry."""
        self._stopped = False
        for _ in range(retries):
            try:
                handler = lambda *a: TestbedHTTPHandler(*a, directory=self.static_dir)
                self.httpd = ReusableTCPServer((self.host, self.port), handler)
                self.port = int(self.httpd.server_address[1])
                self.httpd.transactions = self.transactions
                self.httpd.hros_persona = self.hros_persona
                self.httpd.start_time = time.time()
                break
            except OSError:
                time.sleep(0.5)

        if not self.httpd:
            return False

        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return True

    def get_transactions(self) -> List[HTTPTransaction]:
        with _STATE_LOCK:
            return list(self.transactions)

    def clear_transactions(self) -> None:
        with _STATE_LOCK:
            self.transactions.clear()

    def find_requests(self, path_substring: str) -> List[HTTPTransaction]:
        with _STATE_LOCK:
            return [t for t in self.transactions if path_substring in t.path]

    def stop(self) -> None:
        """Stops server gracefully."""
        self._stopped = True
        if self.httpd:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            except OSError as exc:
                sys.stderr.write(f"[TESTBED] HTTP server shutdown note: {exc}\n")
            self.httpd = None
