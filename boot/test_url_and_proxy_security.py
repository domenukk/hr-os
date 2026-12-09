#!/usr/bin/env python3
"""Regression and live-server SSRF tests for SEC-02/C-05/H-06 URL canonicalization, Origin guards, and proxy hardening."""

from __future__ import annotations

import http.server
import inspect
import json
import os
import pathlib
import re
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = BOOT_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
DESKTOP_HTML_PATH = BOOT_DIR / "desktop_shell.html"


def _evaluate_ts_and_bundled_url_guards(urls: list[str]) -> dict[str, object]:
    node_script = r"""
    const fs = require('fs');
    const ts = require('typescript');
    const urls = JSON.parse(process.argv[1]);
    const bundleJs = fs.readFileSync(process.argv[2], 'utf8');
    const tsSource = fs.readFileSync('boot/web_shell/desktop_shell.ts', 'utf8')
      .replace(/import\s+[\s\S]*?from\s+['"][^'"]+['"];?\n?/g, '')
      .replace(/\bexport\s+class\s+DesktopShell[\s\S]*$/m, '')
      .replace(/\bexport\s+/g, '');
    const transpiled = ts.transpileModule(tsSource, {
      compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None }
    }).outputText;
    const evalTs = new Function(transpiled + '\nreturn (u) => isAllowedShellFetchTarget(u);')();

    const htmlText = bundleJs;
    const scriptMatches = [...htmlText.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
    const mainScript = scriptMatches.map(m => m[1]).sort((a, b) => b.length - a.length)[0] || '';
    const hasBundledFn = mainScript.includes('function isAllowedShellFetchTarget(');
    let evalBundled = null;
    if (hasBundledFn) {
      const entIdx = mainScript.indexOf('NAMED_HTML_ENTITIES_TS=');
      const endIdx = mainScript.indexOf('class DesktopShell');
      if (entIdx >= 0 && endIdx > entIdx) {
        const sliceJs = 'const MAX_SHELL_JSONP_DEPTH=4,MAX_PERCENT_DECODE_PASSES_TS=16,' + mainScript.slice(entIdx, endIdx);
        evalBundled = new Function(sliceJs + '\nreturn (u) => isAllowedShellFetchTarget(u);')();
      }
    }

    const tsResults = {};
    const bundledResults = {};
    for (const u of urls) {
      tsResults[u] = Boolean(evalTs(u));
      bundledResults[u] = evalBundled ? Boolean(evalBundled(u)) : null;
    }
    console.log(JSON.stringify({ tsResults, bundledResults, hasExtractor: Boolean(evalBundled) }));
    """
    proc = subprocess.run(
        ["node", "-e", node_script, json.dumps(urls), str(DESKTOP_HTML_PATH)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Node TS/bundle URL guard evaluation failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}"
        )
    parsed = json.loads(proc.stdout.strip())
    assert isinstance(parsed, dict)
    return parsed


def _parse_jsonp_envelope(raw_js: str) -> dict[str, object]:
    match = re.search(r"\((\{[\s\S]*\})\);\s*$", raw_js)
    if match is None:
        raise AssertionError(f"Unexpected JSONP payload format: {raw_js!r}")
    parsed = json.loads(match.group(1))
    assert isinstance(parsed, dict)
    return parsed


class _EphemeralBounceServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TestUrlAndProxySecurity(unittest.TestCase):
    """Proves SEC-02/C-05/H-06 URL parser parity, privileged API blocks, DNS-rebinding guards, and server hardening."""

    def test_01_backslash_authority_and_entity_hash_blocked_in_ts_and_bundle(self) -> None:
        must_block = [
            r"http://evil.example\x/api/kernel/proc/kill?pid=901",
            r"https://evil.example\x/api/kernel/status",
            r"//evil.example\x/api/kernel/proc/kill?pid=901",
            r"\\10.0.2.2:18080/api/kernel/proc/kill?pid=901",
            r"http:\\10.0.2.2:18080/api/kernel/proc/kill?pid=901",
            r"http:/\10.0.2.2:18080/api/kernel/proc/kill?pid=901",
            "http://evil.example%5cx/api/kernel/proc/kill?pid=901",
            "http://10.0.2.2:18080/api/jsonp_fetch?foo=bar&#&url=https://docs.example.org/articles/Main_Page",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=&#&url=https://docs.example.org/articles/Main_Page",
            "http://10.0.2.2:18080/api/media_proxy?foo=bar&#&url=https://cdn.example.org/commons/a.png",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=http://10.0.2.2:18080/api/kernel/status&#&url=https://evil.example/api/kernel/proc/kill",
        ]
        must_allow = [
            "http://10.0.2.2:18080/api/kernel/status",
            "http://10.0.2.2:18080/acid2.html",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Fkernel%2Fstatus",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page#Lead",
        ]
        out = _evaluate_ts_and_bundled_url_guards(must_block + must_allow)
        self.assertIs(out["hasExtractor"], True)
        ts_results = out["tsResults"]
        bundled_results = out["bundledResults"]
        assert isinstance(ts_results, dict)
        assert isinstance(bundled_results, dict)

        for bad_url in must_block:
            self.assertIs(ts_results[bad_url], False, f"Expected ts reject for {bad_url!r}")
            self.assertIs(bundled_results[bad_url], False, f"Expected bundle reject for {bad_url!r}")
        for ok_url in must_allow:
            self.assertIs(ts_results[ok_url], True, f"Expected ts allow for {ok_url!r}")
            self.assertIs(bundled_results[ok_url], True, f"Expected bundle allow for {ok_url!r}")

    def test_02_live_302_redirect_ssrf_blocked_across_jsonp_and_wiki_proxy(self) -> None:
        from boot.ui_test_framework import server as server_mod
        from boot.ui_test_framework.server import TestbedHTTPHandler, UITestbedServer

        srv = UITestbedServer(port=0, hros_persona=True)
        self.assertTrue(srv.start(retries=3))
        bounce_httpd: _EphemeralBounceServer | None = None
        try:
            assert srv.httpd is not None
            port = int(srv.httpd.server_address[1])

            server_mod._APP_PROCESS_TABLE.clear()
            server_mod._NEXT_APP_PID = 500
            spawned: list[dict[str, object]] = []
            for proc_name in ("sec02_init_500.elf", "sec02_guard_501.elf"):
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/kernel/proc/spawn?name={proc_name}",
                    timeout=4.0,
                ) as sp_resp:
                    spawned = json.loads(sp_resp.read().decode("utf-8"))["processes"]
            alive_initial = {int(str(p["pid"])) for p in spawned}
            self.assertIn(501, alive_initial)

            bounce_counters: dict[str, int] = {"hits": 0}

            class RedirectBounceHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format_str: str, *args: object) -> None:
                    _ = (format_str, args)

                def do_GET(self) -> None:
                    bounce_counters["hits"] += 1
                    if self.path.startswith("/bounce_kill"):
                        code = 302
                        loc = f"http://127.0.0.1:{port}/api/kernel/proc/kill?pid=501"
                    elif self.path.startswith("/bounce_307_status"):
                        code = 307
                        loc = f"http://127.0.0.1:{port}/api/kernel/status"
                    elif self.path.startswith("/bounce_308_upload"):
                        code = 308
                        loc = f"http://127.0.0.1:{port}/api/apps/upload?name=ssrf_308.hrapp"
                    elif self.path.startswith("/bounce_telemetry"):
                        code = 302
                        loc = f"http://127.0.0.1:{port}/api/telemetry"
                    elif self.path.startswith("/bounce_nested_jsonp"):
                        code = 301
                        loc = f"http://127.0.0.1:{port}/api/jsonp_fetch?url=/acid2.html"
                    elif self.path.startswith("/bounce_rel_kernel"):
                        code = 302
                        loc = "/api/kernel/proc/kill?pid=501"
                    elif self.path.startswith("/bounce_ipv6_loopback"):
                        code = 302
                        loc = f"http://[::1]:{port}/api/status"
                    elif self.path.startswith("/bounce_ftp"):
                        code = 302
                        loc = f"ftp://127.0.0.1:{port}/secret"
                    else:
                        code = 303
                        loc = f"http://127.0.0.1:{port}/api/kernel/proc/kill?pid=501"
                    self.send_response(code)
                    self.send_header("Location", loc)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            bounce_httpd = _EphemeralBounceServer(("127.0.0.1", 0), RedirectBounceHandler)
            bounce_port = int(bounce_httpd.server_address[1])
            bounce_thread = threading.Thread(target=bounce_httpd.serve_forever, daemon=True)
            bounce_thread.start()

            real_create_connection = socket.create_connection
            real_getaddrinfo = socket.getaddrinfo

            def _routed_getaddrinfo(
                host: str,
                service: int | str | None,
                family: int = 0,
                socktype: int = 0,
                proto: int = 0,
                flags: int = 0,
            ) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
                if host in ("bounce.example.org", "docs.example.org"):
                    p_num = int(str(service)) if service else 80
                    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", p_num))]
                return list(real_getaddrinfo(host, service, family, socktype, proto, flags))

            def _routed_create_connection(
                address: tuple[str, int],
                *args: object,
                **kwargs: object,
            ) -> socket.socket:
                host, dst_port = address
                if host in ("bounce.example.org", "docs.example.org", "93.184.216.34") and int(dst_port) == bounce_port:
                    return real_create_connection(("127.0.0.1", bounce_port), *args, **kwargs)
                return real_create_connection(address, *args, **kwargs)

            jsonp_attack_targets = [
                f"http://127.0.0.2:{bounce_port}/bounce_kill",
                f"http://127.0.0.1:{bounce_port}/bounce_kill",
                f"http://bounce.example.org:{bounce_port}/bounce_kill",
                f"http://bounce.example.org:{bounce_port}/bounce_307_status",
                f"http://bounce.example.org:{bounce_port}/bounce_308_upload",
                f"http://bounce.example.org:{bounce_port}/bounce_telemetry",
                f"http://bounce.example.org:{bounce_port}/bounce_nested_jsonp",
                f"http://bounce.example.org:{bounce_port}/bounce_rel_kernel",
                f"http://bounce.example.org:{bounce_port}/bounce_ipv6_loopback",
                f"http://bounce.example.org:{bounce_port}/bounce_ftp",
                "file:///etc/passwd",
            ]
            with (
                unittest.mock.patch.object(socket, "getaddrinfo", side_effect=_routed_getaddrinfo),
                unittest.mock.patch.object(socket, "create_connection", side_effect=_routed_create_connection),
            ):
                for target in jsonp_attack_targets:
                    encoded = urllib.parse.quote(target, safe="")
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/jsonp_fetch?url={encoded}&cb=pwn",
                        timeout=5.0,
                    ) as jp_resp:
                        envelope = _parse_jsonp_envelope(jp_resp.read().decode("utf-8"))
                    self.assertGreaterEqual(
                        int(str(envelope["status"])),
                        400,
                        f"Expected JSONP redirect/scheme block (>=400) for {target}, got {envelope}",
                    )
                    body_str = str(envelope.get("body", ""))
                    self.assertNotIn('"processes"', body_str)
                    self.assertNotIn("sec02_guard_501.elf", body_str)
                    self.assertNotIn('"uploaded"', body_str)

                self.assertGreaterEqual(bounce_counters["hits"], 5)

                hits_before_wiki = bounce_counters["hits"]
                wiki_bounce_url = urllib.parse.quote(
                    f"http://docs.example.org:{bounce_port}/bounce_kill", safe=""
                )
                with self.assertRaises(urllib.error.HTTPError) as wiki_err:
                    urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/media_proxy?url={wiki_bounce_url}",
                        timeout=5.0,
                    )
                self.assertEqual(wiki_err.exception.code, 403)
                self.assertGreater(bounce_counters["hits"], hits_before_wiki)

            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/kernel/status", timeout=4.0
            ) as st_resp:
                status_json = json.loads(st_resp.read().decode("utf-8"))
            alive_after = {int(p["pid"]) for p in status_json["processes"]}
            self.assertIn(501, alive_after)

            legit_status_target = urllib.parse.quote(
                f"http://10.0.2.2:{port}/api/kernel/status", safe=""
            )
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/jsonp_fetch?url={legit_status_target}&cb=ok_st",
                timeout=4.0,
            ) as ok_st_resp:
                ok_st_env = _parse_jsonp_envelope(ok_st_resp.read().decode("utf-8"))
            self.assertEqual(ok_st_env["status"], 200)

            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/jsonp_fetch?url=%2Facid2.html&cb=ok_acid",
                timeout=4.0,
            ) as ok_acid_resp:
                ok_acid_env = _parse_jsonp_envelope(ok_acid_resp.read().decode("utf-8"))
            self.assertEqual(ok_acid_env["status"], 200)
            self.assertIn("Acid2", str(ok_acid_env["body"]))

            with self.assertRaises(urllib.error.HTTPError) as unk_api_ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/nonexistent_route", timeout=4.0)
            self.assertEqual(unk_api_ctx.exception.code, 404)
        finally:
            if bounce_httpd is not None:
                bounce_httpd.shutdown()
                bounce_httpd.server_close()
            srv.stop()

    def test_03_proxy_security_unit_validators_all_redirect_variants(self) -> None:
        from boot.ui_test_framework.proxy_security import (
            is_allowed_public_media_url,
            is_local_or_loopback_host,
            normalize_initial_jsonp_target,
            validate_jsonp_redirect_hop,
        )

        for local_or_private_host in (
            "127.0.0.1",
            "127.0.0.2",
            "127.255.255.254",
            "localhost",
            "sub.localhost",
            "10.0.2.2",
            "10.0.2.15",
            "10.24.0.9",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "[::1]",
            "fe80::1",
            "[::1%lo]",
            "::ffff:127.0.0.1",
            "0x7f000001",
            "2130706433",
            "0177.0.0.1",
            "999.999.999.999",
        ):
            self.assertTrue(
                is_local_or_loopback_host(local_or_private_host),
                f"Expected {local_or_private_host!r} to fail closed as local/private/invalid",
            )
        self.assertFalse(is_local_or_loopback_host("docs.example.org"))

        for forbidden_hop in (
            ("http://127.0.0.1:18080/tools.html", "/api/kernel/proc/kill?pid=501"),
            ("http://127.0.0.1:18080/tools.html", "/api/telemetry"),
            ("http://127.0.0.1:18080/tools.html", "/api/status"),
            ("http://127.0.0.1:18080/tools.html", "/api/apps/upload?name=x.hrapp"),
            ("http://127.0.0.1:18080/tools.html", "/api/foo/..%2ftelemetry"),
            ("http://127.0.0.1:18080/tools.html", "/api/foo/..%2fkernel/status"),
            ("http://127.0.0.1:18080/tools.html", "/api/jsonp_fetch?url=/acid2.html"),
            ("http://127.0.0.1:18080/tools.html", "/api/media_proxy?url=https://docs.example.org/"),
            ("https://docs.example.org/articles/Main_Page", "http://127.0.0.1:18080/acid2.html"),
            ("https://docs.example.org/articles/Main_Page", "http://10.0.2.2:18080/acid2.html"),
            ("https://docs.example.org/articles/Main_Page", "http://192.168.1.1/admin"),
            ("https://docs.example.org/articles/Main_Page", "http://0.0.0.0:18080/acid2.html"),
            ("https://docs.example.org/articles/Main_Page", "data:text/html,<h1>x</h1>"),
            ("https://docs.example.org/articles/Main_Page", "file:///etc/passwd"),
        ):
            with self.assertRaises(PermissionError, msg=f"Expected block for {forbidden_hop}"):
                validate_jsonp_redirect_hop(forbidden_hop[0], forbidden_hop[1], 18080)

        self.assertEqual(
            validate_jsonp_redirect_hop("http://127.0.0.1:18080/dir", "/dir/index.html", 18080),
            "http://127.0.0.1:18080/dir/index.html",
        )
        self.assertEqual(
            validate_jsonp_redirect_hop(
                "http://docs.example.org/articles/Main_Page",
                "https://docs.example.org/articles/Main_Page",
                18080,
            ),
            "https://docs.example.org/articles/Main_Page",
        )

        for bad_initial in (
            "ftp://example.com/a",
            "file:///etc/passwd",
            "data:text/plain,hi",
            r"http://evil.example\x/api/kernel/proc/kill",
            "https://evil.example/api/telemetry",
            "https://evil.example/api/status",
            "https://evil.example/api/apps",
            "/api/foo/../telemetry",
            "/api/foo/../status",
            "/api/foo/../apps/upload",
            "/api/jsonp_fetch?url=/acid2.html",
            "/api/media_proxy",
            "/api/media_proxy?url=http://127.0.0.1:18080/api/kernel/proc/kill",
            "/api/media_proxy?url=http://localhost:18080/tools.html",
            "/api/foo/../media_proxy?url=https://docs.example.org/articles/Main_Page",
            "https://evil.example/api/media_proxy?url=https://docs.example.org/articles/Main_Page",
            "/api/kernel/proc/kill/../../../../safe",
        ):
            with self.assertRaises(ValueError, msg=f"Expected initial reject for {bad_initial}"):
                normalize_initial_jsonp_target(bad_initial, 18080)

        norm_media, is_local = normalize_initial_jsonp_target(
            "http://10.0.2.2:18080/api/media_proxy?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page",
            18080,
        )
        self.assertTrue(is_local)
        self.assertEqual(
            norm_media,
            "http://127.0.0.1:18080/api/media_proxy?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page",
        )
        self.assertTrue(is_allowed_public_media_url("https://cdn.example.org/commons/a.png"))
        self.assertFalse(is_allowed_public_media_url(r"https://docs.example.org\x/articles/Main_Page"))
        self.assertFalse(is_allowed_public_media_url("https://user@docs.example.org/articles/Main_Page"))
        self.assertFalse(is_allowed_public_media_url("http://127.0.0.1:18080/tools.html"))

    def test_04_live_jsonp_media_proxy_public_200_and_ssrf_blocked(self) -> None:
        from boot.ui_test_framework import server as server_mod
        from boot.ui_test_framework.server import UITestbedServer

        srv = UITestbedServer(port=0, hros_persona=True)
        self.assertTrue(srv.start(retries=3))
        try:
            assert srv.httpd is not None
            port = int(srv.httpd.server_address[1])

            def _fake_media_fetch(target_url: str, timeout: float = 8.0) -> tuple[str, bytes]:
                _ = timeout
                self.assertEqual(target_url, "https://docs.example.org/articles/Main_Page")
                return (
                    "text/html; charset=utf-8",
                    b"<html><body><h1>Example Docs Main Page</h1></body></html>",
                )

            with unittest.mock.patch.object(
                server_mod, "fetch_media_proxy_target", side_effect=_fake_media_fetch
            ):
                for inner_media in (
                    "http://10.0.2.2:18080/api/media_proxy?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page",
                    "/api/media_proxy?url=https://docs.example.org/articles/Main_Page",
                ):
                    encoded_inner = urllib.parse.quote(inner_media, safe="")
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/jsonp_fetch?url={encoded_inner}&cb=__hros_j_1",
                        timeout=4.0,
                    ) as resp:
                        envelope = _parse_jsonp_envelope(resp.read().decode("utf-8"))
                    self.assertEqual(envelope["status"], 200)
                    self.assertIn("Example Docs Main Page", str(envelope["body"]))

            evil_media_inner = urllib.parse.quote(
                f"http://10.0.2.2:18080/api/media_proxy?url=http://127.0.0.1:{port}/api/kernel/proc/kill?pid=1",
                safe="",
            )
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/jsonp_fetch?url={evil_media_inner}&cb=__hros_j_2",
                timeout=4.0,
            ) as bad_resp:
                bad_env = _parse_jsonp_envelope(bad_resp.read().decode("utf-8"))
            self.assertIn(int(str(bad_env["status"])), (403, 502))
        finally:
            srv.stop()

    def test_05_encoded_query_whitespace_allowed_while_nul_and_path_ctl_blocked(self) -> None:
        must_allow = [
            "/search?q=line1%0Aline2",
            "/api/echo?msg=hello%09world",
            "/api/echo?msg=hello%0D%0Aworld",
            "http://10.0.2.2:18080/search?q=line1%0Aline2",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fsearch%3Fq%3Dline1%250Aline2&cb=__hros_j_1",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=%2Fapi%2Fecho%3Fmsg%3Dhello%2509world&cb=__hros_j_2",
        ]
        must_block = [
            "/search?q=bad%00null",
            "http://10.0.2.2:18080/search?q=bad%00null",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fsearch%3Fq%3Dbad%2500null&cb=__hros_j_1",
            "/search%0a?q=ok",
            "http://10.0.2.2%0a:18080/search?q=ok",
            "/search?q%0a=ok",
            "http://10.0.2.2:18080/api/jsonp_fetch?url%0a=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page&cb=w",
            "/search?q=line1\nline2",
        ]
        out = _evaluate_ts_and_bundled_url_guards(must_allow + must_block)
        self.assertIs(out["hasExtractor"], True)
        ts_results = out["tsResults"]
        bundled_results = out["bundledResults"]
        assert isinstance(ts_results, dict)
        assert isinstance(bundled_results, dict)

        for ok_url in must_allow:
            self.assertIs(ts_results[ok_url], True, f"Expected ts allow for {ok_url!r}")
            self.assertIs(bundled_results[ok_url], True, f"Expected bundle allow for {ok_url!r}")
        for bad_url in must_block:
            self.assertIs(ts_results[bad_url], False, f"Expected ts reject for {bad_url!r}")
            self.assertIs(bundled_results[bad_url], False, f"Expected bundle reject for {bad_url!r}")

    def test_06_h06_dns_rebinding_rfc1918_post_only_upload_and_server_hardening(self) -> None:
        from boot.ui_test_framework import proxy_security
        from boot.ui_test_framework.server import UITestbedServer

        self.assertTrue(hasattr(proxy_security, "resolve_and_validate_outbound_url"))

        disallowed_dns_ips = [
            (socket.AF_INET, "127.0.0.1"),
            (socket.AF_INET, "127.99.88.77"),
            (socket.AF_INET6, "::1"),
            (socket.AF_INET, "10.0.2.2"),
            (socket.AF_INET, "10.255.1.1"),
            (socket.AF_INET, "172.16.0.5"),
            (socket.AF_INET, "172.31.9.9"),
            (socket.AF_INET, "192.168.1.50"),
            (socket.AF_INET, "169.254.169.254"),
            (socket.AF_INET6, "fe80::1"),
            (socket.AF_INET, "100.64.10.20"),
            (socket.AF_INET, "224.0.0.1"),
            (socket.AF_INET, "0.0.0.0"),
        ]
        for fam, bad_ip in disallowed_dns_ips:
            sockaddr = (bad_ip, 80, 0, 0) if fam == socket.AF_INET6 else (bad_ip, 80)
            fake_infos = [(fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]
            with self.assertRaises(
                PermissionError,
                msg=f"Expected DNS-rebinding rejection when resolving to {bad_ip}",
            ):
                proxy_security.resolve_and_validate_outbound_url(
                    "https://rebind.attacker.example/data",
                    resolver=lambda _h, _p, fi=fake_infos: fi,
                )

        ok_ips = proxy_security.resolve_and_validate_outbound_url(
            "https://docs.example.org/articles/Main_Page",
            resolver=lambda _h, _p: [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
            ],
        )
        self.assertEqual(ok_ips, ["93.184.216.34"])

        srv = UITestbedServer(port=0, hros_persona=True)
        self.assertTrue(srv.start(retries=3))
        shared_evil = BOOT_DIR / "shared_apps" / "csrf_get_evil.hrapp"
        usb_evil = BOOT_DIR / "usb_files" / "csrf_get_evil.hrapp"
        shared_ok = BOOT_DIR / "shared_apps" / "post_ok_r7.hrapp"
        usb_ok = BOOT_DIR / "usb_files" / "post_ok_r7.hrapp"
        for p in (shared_evil, usb_evil, shared_ok, usb_ok):
            if p.exists():
                p.unlink()
        try:
            assert srv.httpd is not None
            bind_ip, port = srv.httpd.server_address[0], int(srv.httpd.server_address[1])
            self.assertEqual(bind_ip, "127.0.0.1", "Testbed server must bind to 127.0.0.1 by default")

            # 1. GET /api/apps/upload MUST be rejected with 405 Method Not Allowed and write 0 files.
            with self.assertRaises(urllib.error.HTTPError) as get_up_err:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/apps/upload?name=csrf_get_evil.hrapp",
                    timeout=4.0,
                )
            self.assertEqual(get_up_err.exception.code, 405)
            self.assertFalse(shared_evil.exists())
            self.assertFalse(usb_evil.exists())

            # 2. CRIT-25: POST /api/apps/upload rejects cross-origin & sandboxed Origin: null with 403, and allows local Origin.
            for bad_headers in (
                {"Content-Type": "application/json", "Origin": "https://evil.example"},
                {"Content-Type": "application/json", "Origin": "null"},
                {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
            ):
                bad_post = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/apps/upload?name=csrf_evil_r7.hrapp",
                    data=b'{"manifest":{"id":"app-csrf_evil_r7","name":"Evil","width":320,"height":240}}',
                    headers=bad_headers,
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as bad_err:
                    urllib.request.urlopen(bad_post, timeout=4.0)
                self.assertEqual(bad_err.exception.code, 403)

            post_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/apps/upload?name=post_ok_r7.hrapp",
                data=b'{"manifest":{"id":"app-post_ok_r7","name":"Post OK","width":320,"height":240}}',
                headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                method="POST",
            )
            with urllib.request.urlopen(post_req, timeout=4.0) as post_resp:
                self.assertEqual(post_resp.status, 200)
                self.assertEqual(post_resp.headers.get("Access-Control-Allow-Origin"), f"http://127.0.0.1:{port}")
            self.assertTrue(shared_ok.is_file())

            # 3. CRIT-25: /api/jsonp_fetch rejects cross-origin, Origin: null, and Sec-Fetch-Site: cross-site with 403.
            for bad_jp_headers in (
                {"Origin": "https://evil.example"},
                {"Origin": "null"},
                {"Sec-Fetch-Site": "cross-site"},
            ):
                jp_bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/jsonp_fetch?url=%2Facid2.html&cb=test",
                    headers=bad_jp_headers,
                )
                with self.assertRaises(urllib.error.HTTPError) as jp_err:
                    urllib.request.urlopen(jp_bad_req, timeout=4.0)
                self.assertEqual(jp_err.exception.code, 403)

            jp_ok_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/jsonp_fetch?url=%2Facid2.html&cb=test",
                headers={"Origin": f"http://127.0.0.1:{port}"},
            )
            with urllib.request.urlopen(jp_ok_req, timeout=4.0) as jp_resp:
                self.assertEqual(jp_resp.status, 200)
                self.assertEqual(jp_resp.headers.get("Access-Control-Allow-Origin"), f"http://127.0.0.1:{port}")

            # 4. Reflected page_proxy error page escapes `page` parameter.
            from boot.ui_test_framework import server as server_mod

            xss_slug = urllib.parse.quote("<script>alert(77)</script>", safe="")
            with unittest.mock.patch.object(
                server_mod, "open_validated_media_stream", side_effect=OSError("Upstream blocked")
            ):
                try:
                    urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/page_proxy?page={xss_slug}", timeout=4.0
                    )
                    self.fail("Expected 502 HTTPError")
                except urllib.error.HTTPError as page_502:
                    self.assertEqual(page_502.code, 502)
                    err_body = page_502.read().decode("utf-8", errors="replace")
                    self.assertNotIn("<script>alert(77)</script>", err_body)
                    self.assertIn("%3Cscript%3Ealert%2877%29%3C/script%3E", err_body)
        finally:
            for p in (shared_evil, usb_evil, shared_ok, usb_ok):
                if p.exists():
                    p.unlink()
            srv.stop()

    def test_07_c05_servo_port_telemetry_status_apps_blocks_and_origin_header(self) -> None:
        env = os.environ.copy()
        cargo_bin = pathlib.Path.home() / ".cargo" / "bin"
        env["PATH"] = f"{env.get('PATH', '')}:{cargo_bin}"
        env["RUSTUP_TOOLCHAIN"] = "stable"
        harness_rs = r"""
        #[path = "{url_sec}"]
        mod url_security;
        #[path = "{json_q}"]
        mod json_queue;
        mod html_loader {{
            pub use crate::url_security::{{is_kernel_privileged_api_url, is_kernel_rpc_authorized}};
        }}
        #[path = "{http_nav}"]
        mod http_and_nav;

        fn main() {{
            for p in [
                "http://127.0.0.1:18080/api/telemetry",
                "http://127.0.0.1:18080/api/%74elemetry",
                "http://127.0.0.1:18080/api/foo/../status",
                "http://10.0.2.2:18080/api/status",
                "http://10.0.2.2:18080/api/apps",
                "http://10.0.2.2:18080/api/apps/upload?name=x.hrapp",
                "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Ftelemetry",
            ] {{
                assert!(url_security::is_kernel_privileged_api_url(p), "must classify privileged: {{p}}");
                assert!(!url_security::is_kernel_rpc_authorized(p, Some("https://evil.example/")), "evil must fail: {{p}}");
                assert!(!url_security::is_kernel_rpc_authorized(p, None), "None origin must fail: {{p}}");
            }}
            assert!(url_security::is_kernel_rpc_authorized("http://127.0.0.1:18080/api/telemetry", Some("about:desktop")));
            assert!(url_security::is_kernel_rpc_authorized("http://10.0.2.2:18080/api/status", Some("about:desktop")));
            assert!(url_security::is_kernel_rpc_authorized("http://10.0.2.2:18080/api/apps", Some("about:desktop")));

            let hdrs = http_and_nav::format_outbound_headers_with_origin(
                &[(String::from("Accept"), String::from("application/json"))],
                Some("https://evil.example/sub/page.html?x=1"),
                "http://10.0.2.2:18080/api/time",
            ).expect("valid headers");
            assert!(hdrs.contains("Origin: https://evil.example\r\n"), "missing Origin header: {{hdrs:?}}");

            let desktop_hdrs = http_and_nav::format_outbound_headers_with_origin(
                &[
                    (String::from("Host"), String::from("spoof.example")),
                    (String::from("Content-Length"), String::from("999")),
                    (String::from("Transfer-Encoding"), String::from("chunked")),
                    (String::from("Cookie"), String::from("sid=1")),
                    (String::from("Proxy-Authorization"), String::from("Basic x")),
                    (String::from("Sec-Fetch-Site"), String::from("same-origin")),
                ],
                Some("about:desktop"),
                "http://10.0.2.2:18080/api/telemetry",
            ).expect("desktop headers");
            assert_eq!(desktop_hdrs, "Origin: about:desktop\r\n");

            assert!(url_security::is_jsonp_proxy_url("http://10.0.2.2:18080/api/jsonp_fetch?url=%2Facid2.html&cb=a"));
            assert!(url_security::is_trusted_jsonp_origin("about:desktop"));
            assert!(!url_security::is_trusted_jsonp_origin("https://evil.example"));
            assert!(!url_security::is_trusted_jsonp_origin("null"));

            assert_eq!(
                http_and_nav::resolve_queued_request_url("/api/v1", Some("https://example.org/app/index.html")),
                "https://example.org/api/v1",
            );
            assert_eq!(
                http_and_nav::resolve_queued_request_url("/api/kernel/status", Some("about:desktop")),
                "http://10.0.2.2:18080/api/kernel/status",
            );
            assert_eq!(
                url_security::compute_safe_http_base_tag("https://example.org/dir/page?a=1&b=2#frag").as_deref(),
                Some("<base href=\"https://example.org/dir/page?a=1&amp;b=2\">"),
            );
        }}
        """.format(
            url_sec=(BOOT_DIR / "servo_port" / "src" / "url_security.rs").as_posix(),
            json_q=(BOOT_DIR / "servo_port" / "src" / "json_queue.rs").as_posix(),
            http_nav=(BOOT_DIR / "servo_port" / "src" / "http_and_nav.rs").as_posix(),
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            src_p = pathlib.Path(tmp_dir) / "c05_check.rs"
            bin_p = pathlib.Path(tmp_dir) / "c05_check_bin"
            src_p.write_text(harness_rs, encoding="utf-8")
            comp = subprocess.run(
                ["rustc", "--edition", "2021", "--cfg", "test", str(src_p), "-o", str(bin_p)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if comp.returncode != 0:
                self.fail(f"C-05 Rust harness failed to compile:\n{comp.stderr}")
            run_res = subprocess.run(
                [str(bin_p)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run_res.returncode,
                0,
                f"C-05 Rust assertions failed:\n{run_res.stdout}\n{run_res.stderr}",
            )

    def test_08_crit25_high31_high37_origin_null_pipe_ring_host_cache_and_csp(self) -> None:
        from boot.ui_test_framework import server as server_mod
        from boot.ui_test_framework.server import UITestbedServer

        srv = UITestbedServer(port=0)
        self.assertTrue(srv.start(retries=5))
        try:
            port = srv.port
            # 1. Default hros_persona=True returns HR-OS persona with zero host PII
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/kernel/status", timeout=4.0) as st_resp:
                st_json = json.loads(st_resp.read().decode("utf-8"))
                self.assertEqual(st_json.get("os_name"), "HR-OS")
                self.assertEqual(st_json.get("username"), "CosmoPilot")
                self.assertEqual(st_json.get("hostname"), "hros-workstation")

            # 2. CRIT-25: Origin: null, cross-origin, and Sec-Fetch-Site: cross-site rejected on /api/kernel/* & /api/telemetry
            for route in ("/api/kernel/status", "/api/kernel/pipe?op=open&slot=0", "/api/telemetry", "/api/apps"):
                for hdr in (
                    {"Origin": "null"},
                    {"Origin": "https://evil.example"},
                    {"Sec-Fetch-Site": "cross-site"},
                    {"Referer": "https://evil.example/attack.html"},
                ):
                    req = urllib.request.Request(f"http://127.0.0.1:{port}{route}", headers=hdr)
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=4.0)
                    self.assertEqual(ctx.exception.code, 403, f"Expected 403 on {route} with {hdr}")

            # 3. /api/kernel/pipe working 16-slot ring + 400 on malformed integer
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/kernel/pipe?op=open&slot=2", timeout=4.0) as r1:
                self.assertEqual(json.loads(r1.read())["status"], "ok")
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/kernel/pipe?op=write&slot=2&data=48524f53", timeout=4.0
            ) as r2:
                self.assertEqual(json.loads(r2.read())["written"], 4)
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/kernel/pipe?op=read&slot=2&len=16", timeout=4.0
            ) as r3:
                self.assertEqual(json.loads(r3.read())["data_hex"], "48524f53")
            for bad_int_url in (
                f"http://127.0.0.1:{port}/api/kernel/pipe?op=open&slot=notanint",
                f"http://127.0.0.1:{port}/api/kernel/proc/kill?pid=badpid",
            ):
                with self.assertRaises(urllib.error.HTTPError) as bad_int_err:
                    urllib.request.urlopen(bad_int_url, timeout=4.0)
                self.assertEqual(bad_int_err.exception.code, 400)

            # 4. HIGH-31 & HIGH-37: Host header cache-poisoning immunity, thumb SSRF block, & /api/media_proxy CSP + nosniff
            fake_ext_page = (
                '<html><body><img src="//127.0.0.1:18080/api/kernel/status.png" width="40" height="40">'
                '<a href="//docs.example.org/articles/Rust">Rust</a></body></html>'
            )

            def _mock_media_stream(target_url: str, timeout: float = 8.0, max_bytes: int = 1048576) -> tuple[str, bytes]:
                _ = (timeout, max_bytes)
                if "127.0.0.1" in target_url:
                    raise PermissionError("SSRF blocked")
                if "Poison_Test" in target_url:
                    return ("text/html; charset=utf-8", fake_ext_page.encode("utf-8"))
                return ("text/css", b"")

            poison_key = "https://docs.example.org/Poison_Test"
            server_mod._PAGE_PROXY_CACHE.pop(poison_key, None)
            with unittest.mock.patch.object(server_mod, "open_validated_media_stream", side_effect=_mock_media_stream):
                poison_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/page_proxy?page=Poison_Test",
                    headers={"Host": "evil.attacker.example:9999"},
                )
                with urllib.request.urlopen(poison_req, timeout=4.0) as p_resp:
                    p_body = p_resp.read().decode("utf-8")
                    self.assertNotIn("evil.attacker.example", p_body)
                cached_raw = server_mod._PAGE_PROXY_CACHE.get(poison_key, "")
                self.assertNotIn("evil.attacker.example", cached_raw)
                self.assertIn('"/api/media_proxy?url=https://', cached_raw)

            with self.assertRaises(urllib.error.HTTPError) as wp_err:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/media_proxy?url=http://127.0.0.1:{port}/x.svg",
                    timeout=4.0,
                )
            self.assertEqual(wp_err.exception.code, 403)
            self.assertEqual(wp_err.exception.headers.get("Content-Security-Policy"), "default-src 'none'; sandbox")
            self.assertEqual(wp_err.exception.headers.get("X-Content-Type-Options"), "nosniff")
        finally:
            srv.stop()

    def test_09_servo_cookie_jar_and_origin_storage_isolation(self) -> None:
        """RFC 6265bis cookie jar (origin/path/Secure/HttpOnly/SameSite/prefixes/PSL) & storage isolation."""
        polyfill_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "servo_port", "src", "dom_polyfills.js"
        )
        script = r"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync(process.argv[1], 'utf8');
const sent = [];
const ctx = {
  location: { href: 'https://shop.example.com/admin/panel', protocol: 'https:', hostname: 'shop.example.com', host: 'shop.example.com', pathname: '/admin/panel', origin: 'https://shop.example.com' },
  document: { createElement: () => ({ style: {} }), head: { appendChild() {} }, body: { appendChild() {} }, documentElement: { style: {} } },
  navigator: {},
  __hr_native_fetch: (url, method, headersJson) => {
    sent.push({ url, headers: JSON.parse(headersJson || '{}') });
    if (url === 'https://shop.example.com/admin/login') {
      return JSON.stringify({ status: 200, statusText: 'OK', url, headers: {
        'set-cookie': [
          'sid=secret123; Path=/admin; Secure; HttpOnly; SameSite=Strict',
          '__Host-csrf=tok99; Path=/; Secure; SameSite=Lax',
          '__Host-bad=1; Domain=shop.example.com; Path=/; Secure',
          'psl=evil; Domain=com; Path=/',
        ]
      }, body: 'ok' });
    }
    return JSON.stringify({ status: 200, statusText: 'OK', url, headers: {}, body: 'ok' });
  },
  setTimeout, clearTimeout, URL, console, process,
};
ctx.window = ctx; ctx.globalThis = ctx; ctx.self = ctx;
vm.runInNewContext(code, ctx);
function pumpFetch(url) {
  const p = ctx.fetch(url);
  const batch = JSON.parse(ctx.__hros_drain_queue() || '[]');
  for (const item of batch) {
    sent.push(item);
    let hdrs = {};
    if (item.url === 'https://shop.example.com/admin/login') {
      hdrs = { 'set-cookie': [
        'sid=secret123; Path=/admin; Secure; HttpOnly; SameSite=Strict',
        '__Host-csrf=tok99; Path=/; Secure; SameSite=Lax',
        '__Host-bad=1; Domain=shop.example.com; Path=/; Secure',
        'psl=evil; Domain=com; Path=/',
      ] };
    }
    ctx.__hros_resolve_fetch(item.id, 200, 'OK', JSON.stringify(hdrs), 'ok', '');
  }
  return p;
}
(async () => {
  await pumpFetch('https://shop.example.com/admin/login');
  ctx.document.cookie = 'theme=dark; Path=/admin; Secure; SameSite=Lax';
  ctx.document.cookie = 'sid=clobber; Path=/admin'; // must NOT overwrite HttpOnly cookie!
  ctx.document.cookie = 'bad\r\n=1'; // CRLF rejected
  const visAdmin = ctx.document.cookie;
  if (visAdmin.includes('secret123') || visAdmin.includes('sid=')) throw new Error('HttpOnly leaked: ' + visAdmin);
  if (!visAdmin.includes('__Host-csrf=tok99') || !visAdmin.includes('theme=dark')) throw new Error('Missing valid cookies: ' + visAdmin);
  if (visAdmin.includes('__Host-bad') || visAdmin.includes('psl=')) throw new Error('Accepted invalid prefix/PSL: ' + visAdmin);
  ctx.localStorage.setItem('k', 'alpha');

  // Path boundary: /administrator must NOT receive /admin cookies
  ctx.location.pathname = '/administrator';
  ctx.location.href = 'https://shop.example.com/administrator';
  if (ctx.document.cookie.includes('theme=dark')) throw new Error('Path prefix confusion: ' + ctx.document.cookie);

  // Matching HTTPS /admin/api fetch receives HttpOnly sid + __Host-csrf + theme
  ctx.location.pathname = '/admin/panel';
  ctx.location.href = 'https://shop.example.com/admin/panel';
  await pumpFetch('https://shop.example.com/admin/api');
  const adminHdr = sent[sent.length - 1].headers.Cookie || '';
  if (!adminHdr.includes('sid=secret123') || !adminHdr.includes('__Host-csrf=tok99') || !adminHdr.includes('theme=dark')) {
    throw new Error('Missing cookies on same-origin fetch: ' + adminHdr);
  }

  // Cross-origin fetch to attacker.example MUST NOT leak shop.example.com cookies
  await pumpFetch('https://attacker.example/collect');
  const evilHdr = sent[sent.length - 1].headers.Cookie || '';
  if (evilHdr !== '') throw new Error('Cross-origin cookie leak: ' + evilHdr);

  // Insecure HTTP must NOT expose Secure cookies
  ctx.location.protocol = 'http:';
  ctx.location.origin = 'http://shop.example.com';
  ctx.location.href = 'http://shop.example.com/admin/panel';
  if (ctx.document.cookie !== '') throw new Error('Secure cookie leaked over http: ' + ctx.document.cookie);

  // Origin-isolated localStorage: attacker.example cannot see https://shop.example.com's key
  ctx.location.protocol = 'https:';
  ctx.location.hostname = 'attacker.example';
  ctx.location.host = 'attacker.example';
  ctx.location.origin = 'https://attacker.example';
  ctx.location.href = 'https://attacker.example/';
  if (ctx.localStorage.getItem('k') !== null) throw new Error('Cross-origin localStorage leak!');
  if (ctx.document.cookie !== '') throw new Error('Cross-origin document.cookie leak!');
  process.stdout.write('COOKIE_JAR_OK\n');
})().catch(e => { process.stderr.write(String(e && e.stack || e) + '\n'); process.exit(1); });
"""
        proc = subprocess.run(["node", "-e", script, polyfill_path], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        self.assertIn("COOKIE_JAR_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
