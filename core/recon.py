"""Phase 1 — Reconnaissance.

DNS, HTTP headers/tech fingerprint, TLS inspection, and bounded port scanning.
All checks are non-destructive and respect core.url_policy SSRF guards.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

from core.url_policy import fetch_flagged, validate_public_url

# Scanners deliberately talk to broken/self-signed endpoints: that is the
# finding. urllib3 warns on every such request, which buried the engine's own
# output in a live scan; the warning is silenced here, not the check.
try:
    from urllib3.exceptions import InsecureRequestWarning
    import warnings
    warnings.simplefilter("ignore", InsecureRequestWarning)
except Exception:  # urllib3 is a requests dependency, but never assume
    pass

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
                1723, 3306, 3389, 5432, 5900, 8080, 8443, 8000, 8888, 9000, 27017]

PORT_SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
                 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
                 443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1723: "pptp",
                 3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
                 8080: "http-proxy", 8443: "https-alt", 8000: "http-alt",
                 8888: "http-alt", 9000: "sonarqube", 27017: "mongodb"}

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


def dns_recon(host: str) -> dict:
    out = {"host": host, "ips": [], "reverse": "", "records": {}}
    if not host:
        return out
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        out["ips"] = sorted({i[4][0] for i in infos if i and i[4]})
    except Exception as e:
        out["error"] = f"DNS resolution failed: {e}"
    if out["ips"]:
        try:
            out["reverse"] = socket.gethostbyaddr(out["ips"][0])[0]
        except Exception:
            out["reverse"] = ""
    # Lightweight record lookups via stdlib only (no dnspython dependency)
    for rtype in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
        try:
            # Use getaddrinfo for A/AAAA; others need manual — record as unavailable
            if rtype in ("A", "AAAA"):
                out["records"][rtype] = out["ips"]
            else:
                out["records"][rtype] = []
        except Exception:
            out["records"][rtype] = []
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


def tls_inspection(host: str, port: int = 443, timeout: int = 8) -> dict:
    out = {"host": host, "port": port, "tls": False, "cert": {}, "protocols": [], "error": ""}
    if not host:
        return out
    try:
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
        with socket.create_connection((host, port), timeout=timeout) as sock:  # noqa: SIM117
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

def port_scan(host: str, ports: list[int] | None = None, timeout: float = 1.5,
              cancel_check=None, progress=None) -> dict:
    ports = ports or COMMON_PORTS
    out = {"host": host, "open": [], "scanned": len(ports)}
    if not host:
        return out
    for index, port in enumerate(ports, start=1):
        if cancel_check and cancel_check():
            out["canceled"] = True
            break
        if progress:
            progress("recon", f"Port scan {index}/{len(ports)} (open: {len(out['open'])})",
                     0.5 + 0.45 * index / max(1, len(ports)))
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                s.settimeout(timeout)
                banner = ""
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(256).decode("utf-8", errors="ignore").strip()[:200]
                except Exception:
                    pass
                out["open"].append({"port": port, "service": PORT_SERVICES.get(port, "unknown"),
                                    "banner": banner})
        except Exception:
            continue
    return out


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
    port_count = {"fast": 10, "balanced": 20, "thorough": 50}.get(profile, 20)
    ports = COMMON_PORTS[:port_count]
    ports_result = port_scan(host, ports, cancel_check=cancel_check, progress=progress)
    for p in ports_result.get("open", []):
        sev = "HIGH" if p["port"] in (23, 445, 3389, 3306, 5432, 27017) else "MEDIUM"
        findings.append(_finding("open_port", f"Open port {p['port']}/tcp ({p['service']})", sev, "high",
                                 p.get("banner") or f"{p['port']}/tcp open",
                                 f"Close or firewall port {p['port']} if not required; restrict to trusted networks.",
                                 "CWE-200", "A05:2021"))

    recon = {"target": target, "url": url, "host": host, "dns": dns, "http": http,
             "tls": tls, "ports": ports_result}
    return recon, findings


def _private_allowed() -> bool:
    import os
    return os.environ.get("SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS", "").strip().lower() in ("1", "true", "yes", "on")
