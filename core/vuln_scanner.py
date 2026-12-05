"""Phase 2 — Web vulnerability scanner.

Non-destructive checks mapped to OWASP Top 10 / CWE. Each finding carries
severity, confidence, evidence, remediation, and references.
"""
from __future__ import annotations

import re
import uuid
from urllib.parse import urlencode, urlparse

try:
    import requests
except ImportError:
    requests = None

from core.url_policy import validate_public_url

# Scanners deliberately talk to broken/self-signed endpoints: that is the
# finding. urllib3 warns on every such request, which buried the engine's own
# output in a live scan; the warning is silenced here, not the check.
try:
    from urllib3.exceptions import InsecureRequestWarning
    import warnings
    warnings.simplefilter("ignore", InsecureRequestWarning)
except Exception:  # urllib3 is a requests dependency, but never assume
    pass

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
CANARY = "sscan" + uuid.uuid4().hex[:8]
SQL_ERRORS = [r"you have an error in your sql syntax", r"warning: mysql",
              r"unclosed quotation mark", r"quoted string not properly terminated",
              r"postgresql.*error", r"ora-\d{5}", r"sqlite3\.operationalerror",
              r"syntax error at or near", r"mysql server has gone away"]


def _f(fid, title, severity, confidence, evidence, remediation, cwe="", owasp=""):
    return {"id": fid, "title": title, "severity": severity, "confidence": confidence,
            "evidence": evidence, "remediation": remediation, "cwe": cwe, "owasp": owasp,
            "phase": "vuln"}


def _session(timeout=10):
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    return s


def check_security_headers(url, timeout=10):
    findings = []
    if requests is None:
        return findings, {}
    ok, _ = validate_public_url(url)
    if not ok:
        return findings, {"error": "URL policy blocked target"}
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True, verify=False)
        h = {k.lower(): v for k, v in r.headers.items()}
        if "content-security-policy" not in h:
            findings.append(_f("missing_csp", "Missing Content-Security-Policy header", "MEDIUM", "high",
                               "No CSP header present", "Add a restrictive CSP (default-src 'self'; ...).",
                               "CWE-1021", "A05:2021"))
        if "strict-transport-security" not in h and url.startswith("https://"):
            findings.append(_f("missing_hsts", "Missing Strict-Transport-Security header", "MEDIUM", "high",
                               "No HSTS header on HTTPS", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                               "CWE-319", "A02:2021"))
        if "x-frame-options" not in h and "content-security-policy" not in h:
            findings.append(_f("clickjacking", "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)", "MEDIUM", "high",
                               "Neither header present", "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                               "CWE-1021", "A05:2021"))
        if "x-content-type-options" not in h:
            findings.append(_f("missing_nosniff", "Missing X-Content-Type-Options: nosniff", "LOW", "high",
                               "Header absent", "Add X-Content-Type-Options: nosniff.", "CWE-693", "A05:2021"))
        if "referrer-policy" not in h:
            findings.append(_f("missing_referrer_policy", "Missing Referrer-Policy header", "LOW", "high",
                               "Header absent", "Add Referrer-Policy: strict-origin-when-cross-origin.", "CWE-200", "A05:2021"))
        if "permissions-policy" not in h:
            findings.append(_f("missing_permissions_policy", "Missing Permissions-Policy header", "LOW", "high",
                               "Header absent", "Add a restrictive Permissions-Policy.", "CWE-693", "A05:2021"))
        # Cookie flags
        for c in r.cookies:
            flags = []
            if not c.secure and url.startswith("https://"):
                flags.append("Secure")
            if not c.has_nonstandard_attr("httponly") and not c.has_nonstandard_attr("HttpOnly"):
                # requests doesn't reliably expose HttpOnly; check raw Set-Cookie
                pass
            if flags:
                findings.append(_f("cookie_flags", f"Cookie '{c.name}' missing {', '.join(flags)} flag", "MEDIUM", "medium",
                                   f"Cookie {c.name} lacks {', '.join(flags)}",
                                   f"Set {', '.join(flags)} on cookie '{c.name}'.", "CWE-1004", "A02:2021"))
        # Raw Set-Cookie HttpOnly/SameSite
        raw_cookies = r.headers.get("Set-Cookie", "")
        if raw_cookies and "httponly" not in raw_cookies.lower():
            findings.append(_f("cookie_httponly", "Cookie missing HttpOnly flag", "MEDIUM", "medium",
                               raw_cookies[:200], "Add HttpOnly to session cookies.", "CWE-1004", "A02:2021"))
        return findings, {"status": r.status_code, "headers": dict(r.headers)}
    except Exception as e:
        return findings, {"error": str(e)[:300]}


def check_cors(url, timeout=10):
    findings = []
    if requests is None:
        return findings, {}
    try:
        r = requests.get(url, headers={"Origin": "https://evil.example.com"}, timeout=timeout, verify=False)
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == "https://evil.example.com":
            findings.append(_f("cors_reflection", "CORS reflects arbitrary Origin", "HIGH", "high",
                               f"ACAO={acao} ACAC={acac}",
                               "Validate Origin against an allowlist; never reflect arbitrary origins with credentials.",
                               "CWE-942", "A01:2021"))
        elif acao == "*":
            sev = "HIGH" if acac.lower() == "true" else "MEDIUM"
            findings.append(_f("cors_wildcard", "CORS wildcard Access-Control-Allow-Origin: *", sev, "high",
                               f"ACAO=* ACAC={acac}",
                               "Replace wildcard with an explicit origin allowlist.", "CWE-942", "A01:2021"))
        return findings, {"acao": acao, "acac": acac}
    except Exception as e:
        return findings, {"error": str(e)[:200]}


def check_open_redirect(url, timeout=10):
    findings = []
    if requests is None:
        return findings, {}
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    for param in ("next", "redirect", "url", "return", "continue", "dest"):
        test = base + "?" + urlencode({param: "https://evil.example.com/"})
        try:
            r = requests.get(test, timeout=timeout, allow_redirects=False, verify=False)
            loc = r.headers.get("Location", "")
            if "evil.example.com" in loc:
                findings.append(_f("open_redirect", f"Open redirect via ?{param}=", "MEDIUM", "high",
                                   f"Location: {loc[:200]}",
                                   f"Validate ?{param}= against an allowlist of relative paths.", "CWE-601", "A01:2021"))
                break
        except Exception:
            continue
    return findings, {}


def check_reflected_xss(url, timeout=10):
    findings = []
    if requests is None:
        return findings, {}
    payload = f"<script>{CANARY}</script>"
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    for param in ("q", "search", "query", "name", "input", "id", "page"):
        test = base + "?" + urlencode({param: payload})
        try:
            r = requests.get(test, timeout=timeout, verify=False)
            if payload in r.text:
                findings.append(_f("reflected_xss", f"Reflected XSS via ?{param}=", "HIGH", "high",
                                   f"Payload reflected unencoded in response (param {param})",
                                   f"Encode output for ?{param}= and add CSP; validate input server-side.", "CWE-79", "A03:2021"))
                break
            elif CANARY in r.text:
                findings.append(_f("reflected_xss_encoded", f"Reflected input via ?{param}= (encoded)", "LOW", "medium",
                                   "Canary reflected but script tag encoded",
                                   "Confirm output encoding is context-appropriate.", "CWE-79", "A03:2021"))
                break
        except Exception:
            continue
    return findings, {}


def check_sqli(url, timeout=10):
    findings = []
    if requests is None:
        return findings, {}
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    for param in ("id", "q", "search", "name", "user", "page"):
        try:
            r = requests.get(base + "?" + urlencode({param: "'"}), timeout=timeout, verify=False)
            text = r.text.lower()
            for pat in SQL_ERRORS:
                if re.search(pat, text):
                    findings.append(_f("sqli_error", f"Possible SQL injection via ?{param}=", "HIGH", "medium",
                                       f"SQL error pattern matched: {pat}",
                                       f"Use parameterised queries for ?{param}=; never concatenate input into SQL.", "CWE-89", "A03:2021"))
                    break
            if findings:
                break
        except Exception:
            continue
    return findings, {}


#: Files that are meant to be public. A 200 on these is not a finding, and
#: counting them as one drowned the real hits (robots.txt is the *correct*
#: deployment for most sites).
PUBLIC_FILES = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt"}

#: Proof-of-content markers. A soft-404 SPA answers 200 with the same HTML for
#: every path; only a body that actually looks like the file counts.
SENSITIVE_FILE_SIGNATURES = {
    "/.env": (r"(?mi)^\s*[A-Z0-9_]{2,}\s*=", "environment-variable assignments"),
    "/.git/HEAD": (r"^ref:\s+refs/", "a git ref line"),
    "/server-status": (r"(?i)apache server status|server (version|mpm)", "an Apache status page"),
    "/phpinfo.php": (r"(?i)php version|phpinfo\(\)", "a PHP info page"),
    "/wp-config.php": (r"DB_(NAME|USER|PASSWORD|HOST)", "WordPress database constants"),
    "/config.php": (r"(?i)(password|db_pass|secret|api_key)\s*[=:]", "credential assignments"),
    "/.DS_Store": (r"Bud1", "a macOS .DS_Store header"),
}
SENSITIVE_FILE_PATHS = ("/.env", "/.git/HEAD", "/.DS_Store", "/server-status",
                        "/phpinfo.php", "/wp-config.php", "/config.php")


def check_sensitive_files(url, timeout=10):
    """Probe for exposed config/backup files, requiring proof of content.

    A 200 alone is not evidence: SPA catch-all routers and CDNs return the
    index page for every path. Each candidate must match a signature the real
    file always contains, which is what turns a noisy guess into a defensible
    finding.
    """
    findings = []
    if requests is None:
        return findings, {}
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    hits, rejected = [], []
    for path in SENSITIVE_FILE_PATHS:
        try:
            r = requests.get(base + path, timeout=timeout, verify=False, allow_redirects=False)
        except Exception:
            continue
        if r.status_code != 200 or not r.content:
            continue
        body = r.text[:20000]
        signature, description = SENSITIVE_FILE_SIGNATURES[path]
        if not re.search(signature, body):
            rejected.append(path)
            continue
        hits.append(path)
        sev = "HIGH" if path in ("/.env", "/.git/HEAD", "/wp-config.php") else "MEDIUM"
        findings.append(_f("sensitive_file", f"Sensitive file exposed: {path}", sev, "high",
                           f"GET {path} \u2192 200 ({len(r.content)} bytes, contains {description})",
                           f"Block {path} at the web server / WAF; remove from document root.",
                           "CWE-200", "A05:2021"))
    detail = {"hits": hits}
    if rejected:
        # Keep the probe visible in the report's evidence trail: a reviewer can
        # see the check ran and why a 200 was not treated as a finding.
        detail["soft_404_rejected"] = rejected
    return findings, detail


def check_http_methods(url, timeout=10):
    findings = []
    if requests is None:
        return findings, {}
    for method in ("TRACE", "PUT", "DELETE"):
        try:
            r = requests.request(method, url, timeout=timeout, verify=False)
            if r.status_code not in (405, 501, 403):
                sev = "MEDIUM" if method == "TRACE" else "LOW"
                findings.append(_f("http_method", f"HTTP {method} not disabled ({r.status_code})", sev, "medium",
                                   f"{method} {url} → {r.status_code}",
                                   f"Disable {method} at the web server unless required.", "CWE-16", "A05:2021"))
        except Exception:
            continue
    return findings, {}


def run_vuln_scan(target: str, profile: str = "balanced", cancel_check=None, progress=None) -> tuple[dict, list[dict]]:
    from core.recon import normalize_target
    url = normalize_target(target)
    findings: list[dict] = []
    detail: dict = {}

    checks = [
        ("headers", check_security_headers), ("cors", check_cors),
        ("open_redirect", check_open_redirect), ("xss", check_reflected_xss),
        ("sqli", check_sqli), ("sensitive", check_sensitive_files),
        ("methods", check_http_methods),
    ]
    for index, (name, fn) in enumerate(checks, start=1):
        if cancel_check and cancel_check():
            detail[name] = {"canceled": True}
            break
        if progress:
            progress("vuln", f"Check {index}/{len(checks)}: {name.replace('_', ' ')}…",
                     (index - 1) / len(checks))
        f, d = fn(url, timeout=10)
        findings.extend(f)
        detail[name] = d
    return {"target": target, "url": url, "checks": detail}, findings
