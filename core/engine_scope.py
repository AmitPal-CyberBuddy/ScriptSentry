"""Pinned single-origin egress for HTTP-only Nuclei scans.

This proxy is a transport boundary, NOT a sandbox for malicious binaries or
code templates. Only the adapter's screened HTTP templates may be used.
"""
from __future__ import annotations

import contextlib
import ipaddress
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from core import url_policy


def canonical_host(host):
    name = (host or "").rstrip(".").lower()
    try:
        addr = ipaddress.ip_address(name.strip("[]"))
        # IPv4-mapped IPv6 must have exactly the same policy as IPv4.
        return str(getattr(addr, "ipv4_mapped", None) or addr)
    except ValueError:
        return name.encode("idna").decode("ascii")


def pin_target(target):
    """Resolve once; fail closed on *any* unsafe answer or DNS failure."""
    from core.recon import normalize_target
    url = normalize_target(target)
    ok, reason = url_policy.validate_public_url(url, resolve=False)
    if not ok:
        raise ValueError(reason)
    parsed = urlsplit(url)
    host = canonical_host(parsed.hostname)
    if not host or any(c.isspace() for c in host) or host.startswith("-"):
        raise ValueError("Invalid engine target hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValueError("Invalid target port")
    try:
        addresses = sorted({canonical_host(info[4][0]) for info in
                            socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except OSError as exc:
        raise ValueError(f"Engine target DNS resolution failed: {exc}") from exc
    if not addresses:
        raise ValueError("Engine target DNS returned no addresses")
    for address in [host, *addresses]:
        ok, reason = url_policy.is_safe_destination(address)
        if not ok:
            raise ValueError(reason)
    return {"url": url, "host": host, "port": port, "ips": addresses,
            "scheme": parsed.scheme}


class ScopeProxy:
    """Ephemeral loopback-only forward proxy with a pinned origin and IP.

    Every tunnel/request must name the exact authorized host and port. DNS is
    never consulted for the upstream connection. CONNECT is TLS-only. Non-TLS
    requests are one per connection (no upstream keepalive or request smuggling
    into a second origin). Cross-origin redirects fail even if a template opts
    into them. No general-purpose proxy endpoint is exposed in the dashboard.
    """

    def __init__(self, scope, cancel_check=None):
        self.scope = scope
        self.cancel_check = cancel_check
        self.blocked = 0
        self.connections = 0
        self.upstream_connected = 0
        self.closed = threading.Event()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def setup(self):
                super().setup()
                self.connection.settimeout(10)

            def log_message(self, *args):
                pass

            def _allowed(self, host, port):
                try:
                    return (canonical_host(host) == scope["host"] and port == scope["port"]
                            and not owner.closed.is_set()
                            and not (owner.cancel_check and owner.cancel_check()))
                except (ValueError, UnicodeError):
                    return False

            def _deny(self):
                owner.blocked += 1
                self.send_error(403, "Outside authorized scan origin")

            def _connect(self):
                # Recheck policy in case the operator changes lab mode mid-run;
                # the resolved address itself remains pinned for the scan.
                if owner.closed.is_set() or (owner.cancel_check and owner.cancel_check()):
                    raise OSError("Scan canceled")
                ip = scope["ips"][0]
                ok, reason = url_policy.is_safe_destination(ip)
                if not ok:
                    raise OSError(reason)
                owner.connections += 1
                upstream = socket.create_connection((ip, scope["port"]), timeout=10)
                owner.upstream_connected += 1
                return upstream

            def do_CONNECT(self):
                try:
                    dest = urlsplit("//" + self.path)
                    if scope["scheme"] != "https" or not self._allowed(dest.hostname, dest.port or 443):
                        self._deny()
                        return
                    with self._connect() as upstream:
                        self.send_response(200, "Connection established")
                        self.end_headers()
                        self.wfile.flush()
                        owner.relay(self.connection, upstream)
                except (OSError, ValueError):
                    owner.blocked += 1
                    self.close_connection = True

            def _http(self):
                try:
                    dest = urlsplit(self.path)
                    if (scope["scheme"] != "http" or dest.scheme != "http"
                            or dest.username or dest.password
                            or not self._allowed(dest.hostname, dest.port or 80)):
                        self._deny()
                        return
                    # Prevent ambiguous framing and unbounded request bodies.
                    if self.headers.get("Transfer-Encoding"):
                        owner.blocked += 1
                        self.send_error(400, "Chunked proxy requests are not supported")
                        return
                    lengths = self.headers.get_all("Content-Length", [])
                    if len(lengths) > 1:
                        owner.blocked += 1
                        self.send_error(400)
                        return
                    length = int(lengths[0]) if lengths else 0
                    if length < 0 or length > 2 * 1024 * 1024:
                        owner.blocked += 1
                        self.send_error(413)
                        return
                    body = self.rfile.read(length)
                    if len(body) != length:
                        return
                    path = dest.path or "/"
                    if dest.query:
                        path += "?" + dest.query
                    with self._connect() as upstream:
                        request = f"{self.command} {path} HTTP/1.0\r\n"
                        excluded = {"connection", "proxy-connection", "proxy-authorization",
                                    "transfer-encoding", "keep-alive", "upgrade"}
                        for key, value in self.headers.items():
                            if key.lower() not in excluded:
                                request += f"{key}: {value}\r\n"
                        request += "Connection: close\r\n\r\n"
                        upstream.sendall(request.encode("latin-1") + body)
                        upstream.settimeout(1)
                        deadline = time.monotonic() + 30
                        while time.monotonic() < deadline and not owner.closed.is_set():
                            if owner.cancel_check and owner.cancel_check():
                                break
                            try:
                                data = upstream.recv(65536)
                            except socket.timeout:
                                continue
                            if not data:
                                break
                            self.wfile.write(data)
                except (OSError, ValueError, UnicodeError):
                    owner.blocked += 1
                    self.close_connection = True

            do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = do_TRACE = _http

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.1}, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def relay(self, client, upstream):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not self.closed.is_set():
            if self.cancel_check and self.cancel_check():
                return
            ready, _, _ = select.select([client, upstream], [], [], 0.2)
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return
                (upstream if source is client else client).sendall(data)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.closed.set()
        self.server.shutdown()
        self.server.server_close()
        with contextlib.suppress(RuntimeError):
            self.thread.join(timeout=2)
