"""Phase 1 — Reconnaissance.

DNS, HTTP headers/tech fingerprint, TLS inspection, and bounded port scanning.
All checks are non-destructive and respect core.url_policy SSRF guards.
"""
from __future__ import annotations

import ipaddress
import os
import select
import socket
import struct
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

from core.url_policy import fetch_flagged, is_safe_destination, validate_public_url

# Scanners deliberately talk to broken/self-signed endpoints: that is the
# finding. urllib3 warns on every such request, which buried the engine's own
# output in a live scan; the warning is silenced here, not the check.
try:
    from urllib3.exceptions import InsecureRequestWarning
    import warnings
    warnings.simplefilter("ignore", InsecureRequestWarning)
except Exception:  # urllib3 is a requests dependency, but never assume
    pass

#: Probe order, most-informative first. This is a priority list, not a dump of
#: the IANA table: slicing the *head* of an unsorted list is what produced the
#: original bug, where the default profile scanned 21 ports and could never
#: report 8080, 8443 or 8000 -- the exact ports a web-facing assessment exists
#: to find -- while "thorough" silently stopped at 26 entries so 27017 was
#: unreachable at every profile.
#:
#: Web and remote-access ports come first because a VAPT report is about the
#: target's attack surface; database/file-sharing ports follow, then mail.
COMMON_PORTS = [
    # web / app
    80, 443, 8080, 8000, 8443, 8888, 9000,
    # remote access, the high-risk ones users forget they left open
    22, 3389, 5900, 23, 1723,
    # databases and file sharing
    3306, 5432, 27017, 1433, 6379, 445, 139,
    # mail
    25, 110, 143, 993, 995,
    # name service / rpc / misc
    53, 111, 135,
]

PORT_SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
                 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
                 443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql",
                 1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
                 6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
                 8888: "http-alt", 9000: "sonarqube", 27017: "mongodb"}

#: Ports whose exposure matters enough to rate HIGH on its own.
DANGEROUS_PORTS = frozenset({23, 445, 3389, 3306, 5432, 27017, 1433, 6379})

#: How many ports each profile probes. Every profile must cover all of the
#: web/app ports above, or the scan can look at a site on :8080 and report
#: nothing while claiming to have checked the host.
PORT_PROFILE_COUNT = {"fast": 7, "balanced": 14, "thorough": len(COMMON_PORTS)}


USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


def _finding(fid, title, severity, confidence, evidence, remediation, cwe="", owasp=""):
    return {"id": fid, "title": title, "severity": severity, "confidence": confidence,
            "evidence": evidence, "remediation": remediation, "cwe": cwe, "owasp": owasp,
            "phase": "recon"}


def normalize_target(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        # Bare IP or hostname → assume http for web checks, keep host for ports
        try:
            ipaddress.ip_address(raw)
            return f"http://{raw}"
        except ValueError:
            return f"http://{raw}"
    return raw


def host_of(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


#: DNS record types with a wire type code, for the stdlib resolver below.
_DNS_TYPES = {"CNAME": 5, "NS": 2, "MX": 15, "TXT": 16}
_DNS_SERVERS = ("8.8.8.8", "1.1.1.1", "9.9.9.9")
_DNS_TIMEOUT = 2.5


def _dns_read_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a possibly-compressed DNS name. Returns (name, next_offset)."""
    labels, jumped, seen, end = [], False, 0, offset
    while True:
        if offset >= len(buf):
            raise ValueError("truncated name")
        seen += 1
        if seen > 64:                       # compression loop guard
            raise ValueError("name compression loop")
        length = buf[offset]
        if length & 0xC0 == 0xC0:            # pointer to an earlier offset
            pointer = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                end = offset + 2
                jumped = True
            offset = pointer
            continue
        if length == 0:
            if not jumped:
                end = offset + 1
            return ".".join(labels), end
        labels.append(buf[offset + 1:offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length


def _dns_query(name: str, qtype: int, server: str, timeout: float = _DNS_TIMEOUT) -> list[str]:
    """One UDP query over the wire. No dnspython, no new dependency.

    Raises on transport or protocol failure so the caller can distinguish
    "the record does not exist" (empty list) from "the lookup failed"
    (exception) -- conflating those is how a resolver starts inventing
    answers, which is what this function replaced.
    """
    tid = int.from_bytes(os.urandom(2), "big")
    qname = b""
    for part in name.rstrip(".").split("."):
        if not part:
            continue
        try:
            label = part.encode("idna") if not part.isascii() else part.encode("ascii")
        except UnicodeError:
            label = part.encode("utf-8", "replace")
        qname += bytes([len(label)]) + label
    qname += b"\x00"
    packet = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        data, _addr = sock.recvfrom(4096)
    rid, flags, qdcount, ancount = struct.unpack(">HHHH", data[:8])
    if rid != tid:
        raise ValueError("reply id mismatch")
    if not flags & 0x8000:
        raise ValueError("not a response")
    if flags & 0x000F:                       # NXDOMAIN / SERVFAIL / REFUSED
        return []
    offset = 12
    for _ in range(qdcount):
        _qname, offset = _dns_read_name(data, offset)
        offset += 4
    values = []
    for _ in range(ancount):
        _owner, offset = _dns_read_name(data, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata, start = data[offset:offset + rdlength], offset
        offset += rdlength
        if rtype == 16:                      # TXT: one or more length-prefixed strings
            chunks, pos = [], 0
            while pos < len(rdata):
                size = rdata[pos]
                chunks.append(rdata[pos + 1:pos + 1 + size].decode("utf-8", "replace"))
                pos += 1 + size
            values.append("".join(chunks))
        elif rtype == 15:                    # MX: preference + exchange
            preference = struct.unpack(">H", rdata[:2])[0]
            exchange, _ = _dns_read_name(data, start + 2)
            # RFC 7505 null MX: an empty exchange means "this domain accepts
            # no mail". Printing "0 " looked like a parsing bug.
            values.append(f"{preference} {exchange or '.'}")
        elif rtype in (2, 5):                # NS / CNAME
            target, _ = _dns_read_name(data, start)
            values.append(target)
    return values


def _lookup_records(name: str, qtype: int) -> tuple[list[str], str]:
    """Try each resolver until one answers. Returns (values, error)."""
    last_error = ""
    for server in _DNS_SERVERS:
        try:
            return sorted(_dns_query(name, qtype, server)), ""
        except Exception as exc:             # timeout, refused, malformed reply
            last_error = f"{type(exc).__name__}: {exc}"
    return [], last_error


def dns_recon(host: str) -> dict:
    out = {"host": host, "ips": [], "reverse": "", "records": {},
           "unavailable": []}
    if not host:
        return out
    a_records, aaaa_records = [], []
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for info in infos:
            if info and info[4]:
                address = info[4][0]
                (aaaa_records if ":" in address else a_records).append(address)
        out["ips"] = sorted(set(a_records) | set(aaaa_records))
    except Exception as e:
        out["error"] = f"DNS resolution failed: {e}"
    if out["ips"]:
        try:
            out["reverse"] = socket.gethostbyaddr(out["ips"][0])[0]
        except Exception:
            out["reverse"] = ""
    # A/AAAA come from the system resolver (which honours the host's own
    # DNS config, split-horizon included). The other record types are asked
    # over the wire -- the previous code returned [] for every one of them,
    # so a report showed "MX: none" for a domain with five MX records.
    out["records"]["A"] = sorted(set(a_records))
    out["records"]["AAAA"] = sorted(set(aaaa_records))
    for rtype, qtype in _DNS_TYPES.items():
        values, error = _lookup_records(host, qtype)
        out["records"][rtype] = values
        if error:
            # Say "could not ask" instead of "there are none". An operator
            # reading a report must never mistake a failed lookup for a
            # negative answer.
            out["unavailable"].append(rtype)
    return out


def http_fingerprint(url: str, timeout: int = 10) -> dict:
    out = {"url": url, "status": None, "headers": {}, "tech": [], "cookies": []}
    if requests is None:
        out["error"] = "requests not installed"
        return out
    ok, reason = validate_public_url(url)
    if not ok:
        out["error"] = f"URL policy: {reason}"
        return out
    try:
        # Through the boundary, not around it: a redirect off the authorized
        # host must not be followed (see core.vuln_scanner._policy_get).
        r, host_changed = fetch_flagged(
            url, headers={"User-Agent": USER_AGENT}, timeout=timeout)
        if r is None:
            out["error"] = "No response"
            return out
        if host_changed:
            # Keep the evidence, but say the host moved so the report does not
            # attribute it to the target the operator named.
            out["host_changed"] = True
            out["final_url"] = getattr(r, "url", url)
        out["status"] = r.status_code
        out["final_url"] = r.url
        out["headers"] = dict(r.headers)
        out["cookies"] = [f"{c.name}={c.value[:40]}" for c in r.cookies]
        # Tech hints
        h = {k.lower(): v for k, v in r.headers.items()}
        if "server" in h:
            out["tech"].append(f"Server: {h['server']}")
        if "x-powered-by" in h:
            out["tech"].append(f"X-Powered-By: {h['x-powered-by']}")
        if "x-aspnet-version" in h:
            out["tech"].append(f"ASP.NET: {h['x-aspnet-version']}")
        if "x-generator" in h:
            out["tech"].append(f"Generator: {h['x-generator']}")
        text = r.text[:8000].lower()
        for marker, label in [("wp-content", "WordPress"), ("django", "Django"),
                              ("laravel", "Laravel"), ("rails", "Ruby on Rails"),
                              ("express", "Express"), ("next", "Next.js"),
                              ("react", "React"), ("vue", "Vue.js"), ("angular", "Angular")]:
            if marker in text:
                out["tech"].append(label)
        out["body_snippet"] = r.text[:500]
    except Exception as e:
        out["error"] = str(e)[:300]
    return out


def _decode_peer_cert(der: bytes | None) -> dict:
    """Decode a DER certificate without extra dependencies.

    ``ssl`` cannot give the decoded peer cert when verification is disabled,
    and installing a TLS library just for this is not worth it: the same
    stdlib module exposes the two paths we need (``ssl._ssl._test_decode_cert``
    works on a PEM file, and ``cryptography`` is not a declared dependency).
    """
    if not der:
        return {}
    import tempfile
    try:
        with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der).encode("ascii"))
            path = fh.name
        try:
            # Private but stable stdlib helper used by the ssl module's own
            # tests; guarded so a future removal degrades to "no cert detail".
            decoded = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            try:
                import os as _os
                _os.unlink(path)
            except OSError:
                pass
        subject = {key: value for pair in decoded.get("subject", ()) for key, value in pair}
        issuer = {key: value for pair in decoded.get("issuer", ()) for key, value in pair}
        return {
            "subject": subject.get("commonName", ""),
            "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
            "notAfter": decoded.get("notAfter", ""),
            "notBefore": decoded.get("notBefore", ""),
            "serial": decoded.get("serialNumber", ""),
            "self_signed": subject == issuer,
        }
    except Exception:
        return {}


def _pinned_socket_host(host: str) -> str:
    """Resolve once, reject every unsafe answer, then connect to a literal.

    Checking a hostname and resolving it again inside create_connection would
    leave raw-socket phases vulnerable to DNS rebinding (also in lab mode).
    """
    allowed, reason = is_safe_destination(host)
    if not allowed:
        raise ValueError(reason)
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    addresses = sorted({info[4][0] for info in
                        socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    if not addresses:
        raise ValueError("DNS returned no addresses")
    for address in addresses:
        allowed, reason = is_safe_destination(address)
        if not allowed:
            raise ValueError(reason)
    return addresses[0]


def tls_inspection(host: str, port: int = 443, timeout: int = 8) -> dict:
    out = {"host": host, "port": port, "tls": False, "cert": {}, "protocols": [], "error": ""}
    if not host:
        return out
    try:
        pinned_host = _pinned_socket_host(host)
        ctx = ssl.create_default_context()
        # Verification is off on purpose (we are *inspecting* whatever the
        # target presents, including a broken or self-signed chain). But an
        # unverified context returns an EMPTY peer certificate on Python 3.10+,
        # so the decoded fields are produced from the DER bytes instead.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        # Nested (not combined) so the TLS wrapper is fully unwound before the
        # TCP socket closes; wrapping inside a single `with` closed the socket
        # while the TLS layer still expected to read from it.
        with socket.create_connection((pinned_host, port), timeout=timeout) as sock:  # noqa: SIM117
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                out["tls"] = True
                out["protocol"] = ssock.version()
                out["cipher"] = ssock.cipher()
                der = ssock.getpeercert(binary_form=True)
                cert = _decode_peer_cert(der)
                out["cert"] = {"subject": cert.get("subject", "")[:200],
                               "issuer": cert.get("issuer", "")[:200],
                               "notAfter": cert.get("notAfter", ""),
                               "notBefore": cert.get("notBefore", ""),
                               "serial": cert.get("serial", ""),
                               "self_signed": cert.get("self_signed", False)}
                # Expiry check
                try:
                    exp = datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
                    exp = exp.replace(tzinfo=timezone.utc)
                    days = (exp - datetime.now(timezone.utc)).days
                    out["cert"]["days_until_expiry"] = days
                except Exception:
                    out["cert"]["days_until_expiry"] = None
    except Exception as e:
        out["error"] = str(e)[:300]
    return out


# ``port_scan`` is the one place the engine opens a raw socket, so it enforces
# the destination boundary itself: a host that resolves into
# private/link-local/reserved space is refused before the first connection,
# because the HTTP guard in ``core.url_policy`` does not cover TCP connects.
def port_scan(host: str, ports: list[int] | None = None, timeout: float = 1.5,
              cancel_check=None, progress=None) -> dict:
    ports = ports or COMMON_PORTS
    out = {"host": host, "open": [], "scanned": 0, "skipped": ""}
    if not host:
        return out
    # Same boundary as every HTTP request in the engine. Without this, a scan
    # of a host that resolves to 169.254.169.254 connected to the cloud
    # metadata service and read its banner -- an SSRF primitive reachable
    # through the port phase alone.
    allowed, reason = is_safe_destination(host)
    if not allowed:
        out["skipped"] = reason
        return out
    try:
        pinned_host = _pinned_socket_host(host)
    except (OSError, ValueError) as exc:
        out["skipped"] = str(exc)
        return out
    out["address"] = pinned_host
    out["scanned"] = len(ports)
    for index, port in enumerate(ports, start=1):
        if cancel_check and cancel_check():
            out["canceled"] = True
            break
        if progress:
            progress("recon", f"Port scan {index}/{len(ports)} (open: {len(out['open'])})",
                     0.5 + 0.45 * index / max(1, len(ports)))
        try:
            with socket.create_connection((pinned_host, port), timeout=timeout) as s:
                s.settimeout(timeout)
                banner = _probe_banner(s, port)
                out["open"].append({"port": port, "service": PORT_SERVICES.get(port, "unknown"),
                                    "banner": banner})
        except Exception:
            continue
    return out


#: Ports whose server is expected to speak first. Used only to decide whether
#: waiting for a greeting is worth doing -- the answer itself is read from the
#: socket, never assumed from this list.
_GREETING_PORTS = frozenset({21, 22, 23, 25, 110, 143, 445, 1433, 3306, 5432,
                             5900, 6379, 993, 995})


def _wait_readable(sock: socket.socket, timeout: float) -> bool:
    """True when the peer has bytes ready, without consuming or blocking long.

    A plain ``recv`` on a request/response service costs the full timeout
    before the code can conclude "this server waits for me". On a 10-port scan
    that turned a 1.4s accuracy test into 8s. ``select`` separates "no data
    yet" from "the socket is broken" and costs nothing when data is already
    buffered.
    """
    try:
        ready, _, _ = select.select([sock], [], [], timeout)
        return bool(ready)
    except Exception:
        return False


def _read_available(sock: socket.socket, limit: int = 256) -> bytes:
    """One non-blocking-ish read; empty bytes when the peer said nothing."""
    try:
        sock.settimeout(0.4)
        return sock.recv(limit)
    except Exception:
        return b""


def _probe_banner(sock: socket.socket, port: int) -> str:
    """Grab a banner without assuming every service speaks HTTP.

    The original probe sent ``HEAD / HTTP/1.0`` to every open port. Against a
    real HTTP server that yields a status line; against SSH, SMTP, MySQL or
    Redis it yields either silence or binary junk, so the report showed an
    empty or garbled banner for the very services an assessor most wants
    named. Worse, on any port that waits for the client to speak first, the
    blind ``recv`` burned the full timeout.

    Two cases, decided by ``select`` rather than by sleeping:

      * the peer has already sent something (SSH/SMTP/MySQL/Redis greeting) --
        read it and stop;
      * it has not -- send an HTTP request and read the answer, accepting it
        only if it looks like HTTP.

    This is banner grabbing, not version detection: nothing downstream claims
    a banner implies a vulnerability.
    """
    greeting_expected = port in _GREETING_PORTS
    if _wait_readable(sock, 0.5 if greeting_expected else 0.05):
        banner = _read_available(sock)
        if banner:
            return _clean_banner(banner)
    try:
        sock.settimeout(0.8)
        sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
    except Exception:
        return ""
    if not _wait_readable(sock, 0.6):
        # Nothing came back to an HTTP request: a protocol that waits for its
        # own greeting (MySQL, PostgreSQL, Redis, VNC). Say so honestly rather
        # than inventing a service name.
        return ""
    reply = _read_available(sock)
    if reply[:5] == b"HTTP/" or b"HTTP/" in reply[:16]:
        return _clean_banner(reply)
    return _clean_banner(reply) if reply else ""


def _clean_banner(raw: bytes) -> str:
    """First printable line, length-capped, control bytes stripped."""
    text = raw.decode("utf-8", errors="replace")
    text = "".join(ch if ch.isprintable() or ch in " \r\n\t" else "." for ch in text)
    line = text.strip().splitlines()[0] if text.strip() else ""
    return line.strip()[:200]



def run_recon(target: str, profile: str = "balanced", cancel_check=None,
              progress=None) -> tuple[dict, list[dict]]:
    """Run all recon checks. Returns (recon_dict, findings)."""
    url = normalize_target(target)
    host = host_of(url) or target.strip()
    findings: list[dict] = []

    if progress:
        progress("recon", "DNS resolution…", 0.02)
    dns = dns_recon(host)
    if dns.get("error"):
        findings.append(_finding("dns_failure", "DNS resolution failed", "MEDIUM", "high",
                                 dns["error"], "Verify DNS configuration and target reachability.",
                                 "CWE-400", "A10:2021"))
    if dns.get("ips"):
        for ip in dns["ips"]:
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private and not _private_allowed():
                    findings.append(_finding("private_ip_exposed", f"Host resolves to private IP {ip}",
                                             "LOW", "high", ip,
                                             "Ensure private addresses are not publicly resolvable.", "CWE-200", ""))
            except ValueError:
                pass

    if progress:
        progress("recon", "HTTP fingerprint…", 0.15)
    http = http_fingerprint(url, timeout=10)
    if http.get("error"):
        findings.append(_finding("http_unreachable", "HTTP endpoint unreachable", "INFO", "high",
                                 http["error"], "Check target is up and reachable over HTTP/HTTPS.", "", ""))
    else:
        headers = {k.lower(): v for k, v in http.get("headers", {}).items()}
        if "server" in headers:
            findings.append(_finding("server_disclosure", f"Server header discloses: {headers['server']}",
                                     "LOW", "high", headers["server"],
                                     "Remove or genericise the Server header.", "CWE-200", "A05:2021"))
        if "x-powered-by" in headers:
            findings.append(_finding("powered_by_disclosure", f"X-Powered-By: {headers['x-powered-by']}",
                                     "LOW", "high", headers["x-powered-by"],
                                     "Remove X-Powered-By header.", "CWE-200", "A05:2021"))

    if progress:
        progress("recon", "TLS inspection…", 0.35)
    # Inspect the port the target actually serves TLS on: an explicit port in
    # the URL (https://host:8443) is the engagement's real endpoint, and a
    # hardcoded 443 reported a false "TLS handshake failed" against it.
    tls_port = urlparse(url).port or 443
    tls = tls_inspection(host, tls_port)
    if url.startswith("https://") and not tls.get("tls"):
        # Two very different situations were collapsed into one HIGH finding:
        #
        #   * WRONG_VERSION_NUMBER / connection reset -> the port is not
        #     speaking TLS. Scanning an HTTP port with an https:// URL lands
        #     here. That is an operator mistake, not a target vulnerability,
        #     and rating it HIGH with CWE-295 (improper certificate validation)
        #     is a false positive -- the sort that destroys a report's
        #     credibility on first read.
        #   * anything else (expired/self-signed/incomplete chain) is a real
        #     transport problem worth HIGH.
        #
        # Severity must describe the target, never the person holding the tool.
        error = str(tls.get("error") or "")
        scheme_mismatch = any(
            marker in error
            for marker in ("WRONG_VERSION_NUMBER", "wrong version number",
                           "unknown protocol", "UNEXPECTED_EOF", "reset by peer")
        )
        if scheme_mismatch:
            findings.append(_finding(
                "tls_not_offered", f"No TLS service on port {tls_port}", "INFO", "high",
                error or "The port answered, but not with TLS",
                f"Use http:// for port {tls_port}, or point the scan at the HTTPS "
                f"endpoint. Nothing here indicates a TLS weakness.",
                "", ""))
        else:
            findings.append(_finding("tls_failure", f"TLS handshake failed on {tls_port}", "HIGH", "high",
                                     error,
                                     f"Fix TLS configuration; ensure a valid certificate on {tls_port}.",
                                     "CWE-295", "A02:2021"))
    elif tls.get("tls"):
        days = (tls.get("cert") or {}).get("days_until_expiry")
        if days is not None and days < 30:
            findings.append(_finding("cert_expiring", f"Certificate expires in {days} days", "MEDIUM", "high",
                                     f"notAfter={tls['cert'].get('notAfter')}",
                                     "Renew certificate before expiry.", "CWE-295", "A02:2021"))
        if (tls.get("cert") or {}).get("self_signed"):
            findings.append(_finding("self_signed_cert",
                                     "Certificate is self-signed (no public CA trust)",
                                     "MEDIUM", "high",
                                     f"subject={tls['cert'].get('subject')} issuer={tls['cert'].get('issuer')}",
                                     "Install a certificate issued by a trusted CA; self-signed certs "
                                     "train users to ignore browser warnings and enable MITM.",
                                     "CWE-295", "A02:2021"))
        if tls.get("protocol") in ("TLSv1", "TLSv1.1"):
            findings.append(_finding("weak_tls", f"Weak TLS protocol: {tls['protocol']}", "MEDIUM", "high",
                                     tls["protocol"], "Disable TLS 1.0/1.1; require TLS 1.2+.", "CWE-327", "A02:2021"))

    if progress:
        progress("recon", "Port scan…", 0.5)
    port_count = PORT_PROFILE_COUNT.get(profile, PORT_PROFILE_COUNT["balanced"])
    ports = COMMON_PORTS[:port_count]
    ports_result = port_scan(host, ports, cancel_check=cancel_check, progress=progress)
    for p in ports_result.get("open", []):
        sev = "HIGH" if p["port"] in DANGEROUS_PORTS else "MEDIUM"
        findings.append(_finding("open_port", f"Open port {p['port']}/tcp ({p['service']})", sev, "high",
                                 p.get("banner") or f"{p['port']}/tcp open",
                                 f"Close or firewall port {p['port']} if not required; restrict to trusted networks.",
                                 "CWE-200", "A05:2021"))

        finding = findings[-1]
        address = ports_result.get("address")
        if address:
            address = f"[{address}]" if ":" in address else address
            finding["location"] = f"tcp://{address}:{p['port']}"

    recon = {"target": target, "url": url, "host": host, "dns": dns, "http": http,
             "tls": tls, "ports": ports_result}
    return recon, findings


def _private_allowed() -> bool:
    import os
    return os.environ.get("SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS", "").strip().lower() in ("1", "true", "yes", "on")
