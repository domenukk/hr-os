"""
SSRF-Hardened URL Canonicalization, DNS-Rebinding & Redirect Guards for Testbed Proxies
=======================================================================================
Enforces hop-by-hop HTTP 301/302/303/307/308 redirect validation, privileged API blocks
(`/api/{kernel,telemetry,status,apps}`), fail-closed IP literal parsing, and live DNS
resolution validation (`resolve_and_validate_outbound_url`) for `server.py`.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import html
import http.client
import ipaddress
import posixpath
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from typing import IO, NamedTuple, Optional
from urllib.parse import parse_qs, urlsplit, urlunsplit

_MAX_UNQUOTE_PASSES: int = 16
_MAX_REDIRECT_HOPS: int = 8
_DISALLOWED_IPV4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_DISALLOWED_IPV6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::/96"),
    ipaddress.IPv6Network("::ffff:0:0/96"),
    ipaddress.IPv6Network("::ffff:0:0:0/96"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001::/32"),
    ipaddress.IPv6Network("2001:2::/48"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("2002::/16"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fec0::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)
_PRIVILEGED_API_SEGMENTS: frozenset[str] = frozenset({"kernel", "telemetry", "status", "apps"})

AddrInfoEntry = tuple[object, ...]
DnsResolverFn = Callable[[str, int], Sequence[AddrInfoEntry]]


class ProxyPathInspection(NamedTuple):
    touched_kernel: bool
    touched_jsonp_proxy: bool
    touched_wiki_proxy: bool
    has_traversal: bool


def has_control_chars(value: str) -> bool:
    return any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in value)


def canonicalize_request_path(raw_path: str) -> str:
    norm = posixpath.normpath(urllib.parse.unquote(raw_path or "/").replace("\\", "/"))
    return f"/{norm.lstrip('/')}" if not norm.startswith("/") or norm.startswith("//") else norm


def _convergent_unquote(raw: str) -> Optional[str]:
    if has_control_chars(raw):
        return None
    cur = raw
    for _ in range(_MAX_UNQUOTE_PASSES):
        nxt = urllib.parse.unquote(cur)
        if has_control_chars(nxt):
            return None
        if nxt == cur:
            return cur
        cur = nxt
    return None


def _walk_segments_for_sensitive_routes(path_str: str) -> ProxyPathInspection:
    touched_kernel = False
    touched_jsonp_proxy = False
    touched_wiki_proxy = False
    has_traversal_or_bs = "\\" in path_str or ";" in path_str
    stack: list[str] = []

    def _check_top() -> None:
        nonlocal touched_kernel, touched_jsonp_proxy, touched_wiki_proxy
        if len(stack) >= 2 and stack[0] == "api":
            second = stack[1]
            if second in _PRIVILEGED_API_SEGMENTS:
                touched_kernel = True
            elif second.startswith("jsonp_fetch"):
                touched_jsonp_proxy = True
            elif second.startswith(("media_proxy", "page_proxy", "wiki_proxy")):
                touched_wiki_proxy = True

    for raw_seg in path_str.replace("\\", "/").split("/"):
        if not raw_seg:
            continue
        seg = raw_seg.split(";", 1)[0].lower()
        if not seg or seg == ".":
            continue
        if seg == "..":
            has_traversal_or_bs = True
            if stack:
                stack.pop()
            _check_top()
        else:
            stack.append(seg)
            _check_top()
    _check_top()
    return ProxyPathInspection(
        touched_kernel=touched_kernel,
        touched_jsonp_proxy=touched_jsonp_proxy,
        touched_wiki_proxy=touched_wiki_proxy,
        has_traversal=has_traversal_or_bs,
    )


def inspect_proxy_path(raw_path: str) -> ProxyPathInspection:
    decoded = _convergent_unquote(raw_path or "/")
    if decoded is None:
        return ProxyPathInspection(True, True, True, True)
    r1 = _walk_segments_for_sensitive_routes(raw_path or "/")
    before_frag = decoded.split("#", 1)[0]
    inline_delim = "#" in decoded or "?" in before_frag
    path_only = before_frag.split("?", 1)[0]
    r2 = _walk_segments_for_sensitive_routes(path_only)
    r3 = _walk_segments_for_sensitive_routes(before_frag)
    return ProxyPathInspection(
        touched_kernel=r1.touched_kernel or r2.touched_kernel or r3.touched_kernel,
        touched_jsonp_proxy=r1.touched_jsonp_proxy or r2.touched_jsonp_proxy or r3.touched_jsonp_proxy,
        touched_wiki_proxy=r1.touched_wiki_proxy or r2.touched_wiki_proxy or r3.touched_wiki_proxy,
        has_traversal=r1.has_traversal or r2.has_traversal or r3.has_traversal or inline_delim,
    )


def is_allowed_public_media_url(target_url: str) -> bool:
    if not target_url or has_control_chars(target_url):
        return False
    trimmed = target_url.strip()
    if trimmed.startswith(("\\", "/\\")):
        return False
    try:
        parsed = validate_http_url_basics(trimmed)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "." not in host or is_local_or_loopback_host(host):
        return False
    insp = inspect_proxy_path(parsed.path or "/")
    return not (insp.touched_kernel or insp.touched_jsonp_proxy or insp.touched_wiki_proxy)


def is_disallowed_outbound_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if any(ip_obj in net for net in _DISALLOWED_IPV6_NETS):
            return True
        if ip_obj.ipv4_mapped is not None:
            return True
        if ip_obj.sixtofour is not None:
            return True
        if ip_obj.teredo is not None:
            return True
    elif any(ip_obj in net for net in _DISALLOWED_IPV4_NETS):
        return True

    return (
        not ip_obj.is_global
        or ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    )


def _looks_like_ip_or_ambiguous_literal(raw_host: str, stripped_host: str) -> bool:
    if any(ch in raw_host for ch in (":", "[", "]", "%")):
        return True
    labels = stripped_host.split(".")
    if any(not lbl for lbl in labels):
        return True
    last = labels[-1]
    if last[0].isdigit():
        return True
    return all(
        lbl.isdigit() or (lbl.startswith("0x") and len(lbl) > 2)
        for lbl in labels
    )


def is_local_or_loopback_host(hostname: str) -> bool:
    raw_trimmed = hostname.strip()
    host = raw_trimmed.strip("[]").lower().rstrip(".")
    if not host or host in ("localhost", "10.0.2.2", "10.0.2.15", "0.0.0.0", "::1", "::"):
        return True
    if host.endswith(".localhost") or "%" in raw_trimmed:
        return True
    try:
        parsed_ip = ipaddress.ip_address(host)
        return is_disallowed_outbound_ip(parsed_ip)
    except ValueError as ip_err:
        if _looks_like_ip_or_ambiguous_literal(raw_trimmed, host):
            return True
        _ = ip_err
    try:
        packed = socket.inet_aton(host)
        return is_disallowed_outbound_ip(ipaddress.IPv4Address(packed))
    except OSError:
        return False


def _default_tcp_resolver(host: str, port: int) -> Sequence[AddrInfoEntry]:
    return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)


def resolve_and_validate_outbound_url(
    target_url: str,
    resolver: DnsResolverFn = _default_tcp_resolver,
) -> list[str]:
    try:
        parsed = validate_http_url_basics(target_url)
    except ValueError as exc:
        raise PermissionError(f"Invalid outbound URL: {exc}") from exc

    insp = inspect_proxy_path(parsed.path or "/")
    if insp.touched_kernel or insp.touched_jsonp_proxy or insp.touched_wiki_proxy:
        raise PermissionError("Outbound proxy request to privileged API endpoint forbidden")

    raw_host = parsed.hostname or ""
    if is_local_or_loopback_host(raw_host):
        raise PermissionError(f"Outbound host {raw_host!r} is local, private, or ambiguous")

    clean_host = raw_host.strip().strip("[]").lower().rstrip(".")
    eff_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addr_infos = resolver(clean_host, eff_port)
    except (OSError, ValueError) as exc:
        raise PermissionError(f"DNS resolution failed for {clean_host!r}: {exc}") from exc

    if not addr_infos:
        raise PermissionError(f"DNS resolution returned no addresses for {clean_host!r}")

    validated_ips: list[str] = []
    for entry in addr_infos:
        if len(entry) < 5 or not isinstance(entry[4], tuple) or not entry[4]:
            raise PermissionError(f"Malformed addrinfo entry for {clean_host!r}")
        ip_str = str(entry[4][0]).strip()
        if "%" in ip_str:
            raise PermissionError(f"Scoped IPv6 address forbidden for {clean_host!r}")
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise PermissionError(f"Invalid resolved IP {ip_str!r} for {clean_host!r}") from exc
        if is_disallowed_outbound_ip(ip_obj):
            raise PermissionError(
                f"DNS-rebinding / private IP {ip_obj} blocked for {clean_host!r}"
            )
        norm_ip = str(ip_obj)
        if norm_ip not in validated_ips:
            validated_ips.append(norm_ip)
    return validated_ips


def validate_http_url_basics(target_url: str) -> urllib.parse.SplitResult:
    if not target_url or has_control_chars(target_url):
        raise ValueError("Empty or control-character URL rejected")
    trimmed = target_url.strip()
    if trimmed.startswith(("\\", "/\\")):
        raise ValueError("Backslash authority prefix rejected")
    parsed = urlsplit(trimmed)
    _ = parsed.port
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported URL scheme or empty host: {scheme!r}")
    after_scheme = trimmed[len(parsed.scheme) + 1 :]
    if not after_scheme.startswith("//"):
        raise ValueError("Malformed HTTP authority delimiter")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "\\" in parsed.netloc
    ):
        raise ValueError("Credentials or backslashes in authority forbidden")
    decoded_netloc = _convergent_unquote(parsed.netloc)
    if decoded_netloc is None or any(ch in decoded_netloc for ch in ("@", "/", "\\", "?", "#", ";", " ")):
        raise ValueError("Encoded delimiter in authority forbidden")
    return parsed


def is_testbed_server_endpoint(url: str, server_port: int) -> bool:
    try:
        parsed = validate_http_url_basics(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if host not in ("127.0.0.1", "localhost", "10.0.2.2"):
        return False
    return parsed.port in (None, 18080, server_port)


def normalize_initial_jsonp_target(raw_url: str, server_port: int) -> tuple[str, bool]:
    if not raw_url or has_control_chars(raw_url):
        raise ValueError("Invalid JSONP target URL")
    if raw_url.startswith("/") and not raw_url.startswith(("//", "/\\")):
        candidate = f"http://127.0.0.1:{server_port}{raw_url}"
    else:
        parsed_raw = validate_http_url_basics(raw_url)
        raw_host = (parsed_raw.hostname or "").lower().rstrip(".")
        raw_port = parsed_raw.port
        if raw_host == "10.0.2.2" and raw_port in (None, 18080, 8080, 8000, server_port):
            candidate = urlunsplit(
                ("http", f"127.0.0.1:{server_port}", parsed_raw.path, parsed_raw.query, "")
            )
        elif raw_host in ("127.0.0.1", "localhost") and raw_port in (None, 18080, server_port):
            candidate = urlunsplit(
                ("http", f"127.0.0.1:{server_port}", parsed_raw.path, parsed_raw.query, "")
            )
        else:
            candidate = raw_url

    parsed = validate_http_url_basics(candidate)
    insp = inspect_proxy_path(parsed.path or "/")
    if insp.touched_jsonp_proxy:
        raise ValueError("Nested JSONP proxy hop forbidden")
    is_local_srv = is_testbed_server_endpoint(candidate, server_port)
    if insp.touched_wiki_proxy:
        media_target = extract_media_proxy_target(parsed.query)
        if (
            not is_local_srv
            or insp.has_traversal
            or not media_target
            or not is_allowed_public_media_url(media_target)
            or not is_allowed_public_media_url(urllib.parse.unquote(media_target))
        ):
            raise ValueError("Disallowed /api/media_proxy JSONP target")
    if insp.touched_kernel and insp.has_traversal:
        raise ValueError("Path traversal or path parameter into privileged API forbidden")
    if insp.touched_kernel and not is_local_srv:
        raise ValueError("Non-testbed privileged API target forbidden")
    if is_local_srv and ";" in (urllib.parse.unquote(parsed.path or "/")):
        if (parsed.path or "/").lstrip("/").lower().startswith("api"):
            raise ValueError("Path parameter on local /api/* endpoint forbidden")
    canon_path = canonicalize_request_path(parsed.path or "/")
    normalized = urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, canon_path, parsed.query, "")
    )
    return normalized, is_local_srv


def _validate_and_pin_jsonp_redirect(
    source_url: str,
    location_url: str,
    server_port: int,
    resolve_dns: bool = False,
    resolver: DnsResolverFn = _default_tcp_resolver,
) -> tuple[str, list[str]]:
    if not location_url or has_control_chars(location_url):
        raise PermissionError("Invalid redirect Location header")
    resolved = urllib.parse.urljoin(source_url, location_url.strip())
    try:
        parsed = validate_http_url_basics(resolved)
    except ValueError as exc:
        raise PermissionError(f"Blocked unsafe redirect target: {exc}") from exc

    insp = inspect_proxy_path(parsed.path or "/")
    if insp.touched_kernel or insp.touched_jsonp_proxy or insp.touched_wiki_proxy:
        raise PermissionError("Blocked redirect to privileged API or proxy endpoint")

    dst_host = parsed.hostname or ""
    if is_local_or_loopback_host(dst_host):
        if not (
            is_testbed_server_endpoint(source_url, server_port)
            and is_testbed_server_endpoint(resolved, server_port)
        ):
            raise PermissionError("Blocked cross-origin or cross-loopback redirect SSRF")
        canon_path = canonicalize_request_path(parsed.path or "/")
        if canon_path.lower().startswith("/api") and ";" in canon_path:
            raise PermissionError("Blocked semicolon parameter on /api redirect")
        local_dest = urlunsplit(
            ("http", f"127.0.0.1:{server_port}", canon_path, parsed.query, "")
        )
        return local_dest, ["127.0.0.1"]

    pinned_ips = resolve_and_validate_outbound_url(resolved, resolver=resolver) if resolve_dns else []
    return resolved, pinned_ips


def validate_jsonp_redirect_hop(
    source_url: str,
    location_url: str,
    server_port: int,
    resolve_dns: bool = False,
    resolver: DnsResolverFn = _default_tcp_resolver,
) -> str:
    safe_url, _ = _validate_and_pin_jsonp_redirect(
        source_url, location_url, server_port, resolve_dns=resolve_dns, resolver=resolver
    )
    return safe_url


def _connect_pinned_socket(
    pinned_ips: Sequence[str],
    port: int,
    timeout: object,
    source_address: Optional[tuple[str, int]],
    allow_local_loopback: bool,
) -> socket.socket:
    if not pinned_ips:
        raise PermissionError("No validated outbound IP addresses pinned for connection")
    last_err: Optional[OSError] = None
    eff_timeout: Optional[float] = timeout if isinstance(timeout, (int, float)) else None
    for raw_ip in pinned_ips:
        ip_obj = ipaddress.ip_address(raw_ip)
        if not (allow_local_loopback and str(ip_obj) == "127.0.0.1"):
            if is_disallowed_outbound_ip(ip_obj):
                raise PermissionError(f"Refused socket connect to disallowed IP {ip_obj}")
        target_addr = (str(ip_obj), int(port))
        try:
            if eff_timeout is not None and source_address is not None:
                return socket.create_connection(target_addr, eff_timeout, source_address)
            if eff_timeout is not None:
                return socket.create_connection(target_addr, eff_timeout)
            if source_address is not None:
                return socket.create_connection(target_addr, source_address=source_address)
            return socket.create_connection(target_addr)
        except OSError as exc:
            last_err = exc
    assert last_err is not None
    raise last_err


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting directly to pre-validated `(ip, port)` while preserving `Host`."""

    def __init__(
        self,
        host: str,
        pinned_ips: Sequence[str],
        allow_local_loopback: bool = False,
        port: Optional[int] = None,
        timeout: Optional[float] = None,
        source_address: Optional[tuple[str, int]] = None,
        blocksize: int = 8192,
    ) -> None:
        if timeout is not None:
            super().__init__(
                host, port=port, timeout=timeout, source_address=source_address, blocksize=blocksize
            )
        else:
            super().__init__(
                host, port=port, source_address=source_address, blocksize=blocksize
            )
        self._pinned_ips = tuple(pinned_ips)
        self._allow_local_loopback = allow_local_loopback

    def connect(self) -> None:
        self.sock = _connect_pinned_socket(
            self._pinned_ips,
            self.port,
            self.timeout,
            self.source_address,
            self._allow_local_loopback,
        )
        if self._tunnel_host:
            self._tunnel()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinning TCP to validated `(ip, port)` with original `Host` and TLS SNI/hostname verification."""

    def __init__(
        self,
        host: str,
        pinned_ips: Sequence[str],
        sni_hostname: str,
        ssl_context: ssl.SSLContext,
        port: Optional[int] = None,
        timeout: Optional[float] = None,
        source_address: Optional[tuple[str, int]] = None,
        blocksize: int = 8192,
    ) -> None:
        if timeout is not None:
            super().__init__(
                host,
                port=port,
                timeout=timeout,
                source_address=source_address,
                context=ssl_context,
                blocksize=blocksize,
            )
        else:
            super().__init__(
                host,
                port=port,
                source_address=source_address,
                context=ssl_context,
                blocksize=blocksize,
            )
        self._pinned_ips = tuple(pinned_ips)
        self._sni_hostname = sni_hostname
        self._ssl_ctx = ssl_context

    def connect(self) -> None:
        raw_sock = _connect_pinned_socket(
            self._pinned_ips,
            self.port,
            self.timeout,
            self.source_address,
            allow_local_loopback=False,
        )
        try:
            if self._tunnel_host:
                self.sock = raw_sock
                self._tunnel()
            self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self._sni_hostname)
        except BaseException:
            raw_sock.close()
            raise


class _OutboundIpPinStore:
    """Stores single-use validated IP pins keyed by `(scheme, host, port)` across initial & redirect hops."""

    def __init__(
        self,
        resolver: DnsResolverFn = _default_tcp_resolver,
        local_server_port: Optional[int] = None,
    ) -> None:
        self._resolver = resolver
        self._local_server_port = local_server_port
        self._pins: dict[tuple[str, str, int], tuple[list[str], bool]] = {}

    @staticmethod
    def _endpoint_key(url: str) -> tuple[str, str, int]:
        parsed = validate_http_url_basics(url)
        scheme = parsed.scheme.lower()
        clean_host = (parsed.hostname or "").strip().strip("[]").lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        return (scheme, clean_host, int(port))

    def pin_local_testbed(self, url: str) -> None:
        key = self._endpoint_key(url)
        if key[0] != "http" or key[1] != "127.0.0.1" or key[2] != self._local_server_port:
            raise PermissionError("Invalid local testbed pin target")
        self._pins[key] = (["127.0.0.1"], True)

    def resolve_and_pin(self, url: str) -> list[str]:
        ips = resolve_and_validate_outbound_url(url, resolver=self._resolver)
        key = self._endpoint_key(url)
        self._pins[key] = (list(ips), False)
        return ips

    def consume_for_request(self, url: str) -> tuple[list[str], bool, str]:
        key = self._endpoint_key(url)
        entry = self._pins.pop(key, None)
        if entry is not None:
            return entry[0], entry[1], key[1]
        if (
            self._local_server_port is not None
            and key[0] == "http"
            and key[1] == "127.0.0.1"
            and key[2] == self._local_server_port
        ):
            return ["127.0.0.1"], True, key[1]
        ips = resolve_and_validate_outbound_url(url, resolver=self._resolver)
        return ips, False, key[1]


class PinnedHTTPHandler(urllib.request.HTTPHandler):
    """Dispatches outbound HTTP requests exclusively over `PinnedHTTPConnection`."""

    def __init__(self, pin_store: _OutboundIpPinStore) -> None:
        super().__init__()
        self._pin_store = pin_store

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        try:
            ips, allow_local, _ = self._pin_store.consume_for_request(req.full_url)
        except (PermissionError, ValueError) as exc:
            raise urllib.error.HTTPError(
                req.full_url, 403, str(exc), http.client.HTTPMessage(), None
            ) from exc

        def _build_conn(
            host: str,
            port: Optional[int] = None,
            timeout: object = None,
            source_address: Optional[tuple[str, int]] = None,
            blocksize: int = 8192,
        ) -> http.client.HTTPConnection:
            eff_to = timeout if isinstance(timeout, (int, float)) else None
            return PinnedHTTPConnection(
                host,
                pinned_ips=ips,
                allow_local_loopback=allow_local,
                port=port,
                timeout=eff_to,
                source_address=source_address,
                blocksize=blocksize,
            )

        return self.do_open(_build_conn, req)


class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Dispatches outbound HTTPS requests over `PinnedHTTPSConnection` with verified TLS SNI."""

    def __init__(
        self,
        pin_store: _OutboundIpPinStore,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        super().__init__(context=ctx)
        self._pin_store = pin_store
        self._ssl_ctx = ctx

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        try:
            ips, _, sni_host = self._pin_store.consume_for_request(req.full_url)
        except (PermissionError, ValueError) as exc:
            raise urllib.error.HTTPError(
                req.full_url, 403, str(exc), http.client.HTTPMessage(), None
            ) from exc

        def _build_tls_conn(
            host: str,
            port: Optional[int] = None,
            timeout: object = None,
            source_address: Optional[tuple[str, int]] = None,
            context: Optional[ssl.SSLContext] = None,
            blocksize: int = 8192,
        ) -> http.client.HTTPSConnection:
            active_ctx = context if context is not None else self._ssl_ctx
            eff_to = timeout if isinstance(timeout, (int, float)) else None
            return PinnedHTTPSConnection(
                host,
                pinned_ips=ips,
                sni_hostname=sni_host,
                ssl_context=active_ctx,
                port=port,
                timeout=eff_to,
                source_address=source_address,
                blocksize=blocksize,
            )

        return self.do_open(_build_tls_conn, req, context=self._ssl_ctx)


def build_pinned_opener(
    pin_store: _OutboundIpPinStore,
    redirect_handler: urllib.request.HTTPRedirectHandler,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        PinnedHTTPHandler(pin_store),
        PinnedHTTPSHandler(pin_store, ssl_context=ssl_context),
        redirect_handler,
    )


class SafeJsonpRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates and re-pins resolved IPs on every 301/302/303/307/308 redirect hop for `/api/jsonp_fetch`."""

    def __init__(
        self,
        server_port: int,
        pin_store: Optional[_OutboundIpPinStore] = None,
        resolver: DnsResolverFn = _default_tcp_resolver,
    ) -> None:
        super().__init__()
        self.server_port = server_port
        self._pin_store = pin_store
        self._resolver = resolver
        self._hops = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        self._hops += 1
        if self._hops > _MAX_REDIRECT_HOPS:
            raise urllib.error.HTTPError(req.full_url, 403, "Redirect hop limit exceeded", headers, fp)
        try:
            safe_url, pinned_ips = _validate_and_pin_jsonp_redirect(
                req.full_url,
                newurl,
                self.server_port,
                resolve_dns=True,
                resolver=self._resolver,
            )
            if self._pin_store is not None:
                if is_testbed_server_endpoint(safe_url, self.server_port):
                    self._pin_store.pin_local_testbed(safe_url)
                else:
                    key = _OutboundIpPinStore._endpoint_key(safe_url)
                    self._pin_store._pins[key] = (list(pinned_ips), False)
        except PermissionError as exc:
            raise urllib.error.HTTPError(req.full_url, 403, str(exc), headers, fp) from exc
        next_req = super().redirect_request(req, fp, code, msg, headers, safe_url)
        if next_req is not None and not is_testbed_server_endpoint(safe_url, self.server_port):
            next_req.headers.pop("Host", None)
            next_req.headers.pop("host", None)
        return next_req


class SafeMediaRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforces public host, DNS pinning, & route restrictions on every media/page proxy redirect hop."""

    def __init__(
        self,
        pin_store: Optional[_OutboundIpPinStore] = None,
        resolver: DnsResolverFn = _default_tcp_resolver,
    ) -> None:
        super().__init__()
        self._pin_store = pin_store
        self._resolver = resolver
        self._hops = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        self._hops += 1
        if self._hops > _MAX_REDIRECT_HOPS:
            raise urllib.error.HTTPError(req.full_url, 403, "Redirect hop limit exceeded", headers, fp)
        if not newurl or has_control_chars(newurl):
            raise urllib.error.HTTPError(
                req.full_url, 403, "Invalid media proxy redirect Location", headers, fp
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl.strip())
        unquoted = urllib.parse.unquote(resolved)
        parsed = urlsplit(resolved)
        insp = inspect_proxy_path(parsed.path or "/")
        if (
            insp.touched_kernel
            or insp.touched_jsonp_proxy
            or insp.touched_wiki_proxy
            or not is_allowed_public_media_url(resolved)
            or not is_allowed_public_media_url(unquoted)
        ):
            raise urllib.error.HTTPError(
                req.full_url,
                403,
                "Media proxy redirect restricted to public hosts",
                headers,
                fp,
            )
        try:
            if self._pin_store is not None:
                self._pin_store.resolve_and_pin(resolved)
            else:
                resolve_and_validate_outbound_url(resolved, resolver=self._resolver)
        except PermissionError as exc:
            raise urllib.error.HTTPError(req.full_url, 403, str(exc), headers, fp) from exc
        next_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if next_req is not None:
            next_req.headers.pop("Host", None)
            next_req.headers.pop("host", None)
        return next_req


def fetch_jsonp_target(
    raw_url: str,
    server_port: int,
    timeout: float = 12.0,
    resolver: DnsResolverFn = _default_tcp_resolver,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> tuple[int, str]:
    try:
        local_url, is_local_srv = normalize_initial_jsonp_target(raw_url, server_port)
        pin_store = _OutboundIpPinStore(
            resolver=resolver,
            local_server_port=server_port if is_local_srv else None,
        )
        if is_local_srv:
            pin_store.pin_local_testbed(local_url)
        else:
            pin_store.resolve_and_pin(local_url)
        req_headers = {"User-Agent": "HR-OS-JSONP/1.0"}
        if is_local_srv:
            req_headers["Host"] = f"127.0.0.1:{server_port}"
        req = urllib.request.Request(local_url, headers=req_headers)
        opener = build_pinned_opener(
            pin_store,
            SafeJsonpRedirectHandler(server_port, pin_store=pin_store, resolver=resolver),
            ssl_context=ssl_context,
        )
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except PermissionError as exc:
        return 403, str(exc)
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc)
    except Exception as exc:
        return 502, str(exc)


def extract_media_proxy_target(raw_query: str) -> str:
    if "url=" in raw_query:
        return html.unescape(urllib.parse.unquote(raw_query.split("url=", 1)[1])).strip()
    qs = parse_qs(raw_query)
    return html.unescape(qs.get("url", [""])[0]).strip()


def open_validated_media_stream(
    target_url: str,
    timeout: float = 8.0,
    max_bytes: int = 16 * 1024 * 1024,
    resolver: DnsResolverFn = _default_tcp_resolver,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> tuple[str, bytes]:
    if not is_allowed_public_media_url(target_url) or not is_allowed_public_media_url(
        urllib.parse.unquote(target_url)
    ):
        raise PermissionError("Media proxy restricted to public external hosts")
    pin_store = _OutboundIpPinStore(resolver=resolver)
    pin_store.resolve_and_pin(target_url)
    req = urllib.request.Request(
        target_url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; x86_64; rv:109.0) Gecko/20100101 HR-OS/2.0"
        },
    )
    opener = build_pinned_opener(
        pin_store,
        SafeMediaRedirectHandler(pin_store=pin_store, resolver=resolver),
        ssl_context=ssl_context,
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "application/octet-stream")
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError(f"Proxied media payload exceeded {max_bytes} bytes")
            return content_type, data
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            raise PermissionError(str(exc)) from exc
        raise


def fetch_media_proxy_target(target_url: str, timeout: float = 8.0) -> tuple[str, bytes]:
    return open_validated_media_stream(target_url, timeout=timeout)
