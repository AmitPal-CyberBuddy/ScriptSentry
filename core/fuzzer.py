"""Phase 3 — Fuzzer: directory, parameter, and content discovery.

Bounded, rate-limited, cancel-aware. No POST bruteforce by default.
"""
from __future__ import annotations

import difflib
import re
import time
import uuid
from urllib.parse import urlencode, urljoin, urlparse

try:
    import requests
except ImportError:
    requests = None

from core.url_policy import fetch_flagged, validate_public_url


def _pace(delay):
    """Wait between fuzz requests at the operator's limit (no-op when unset)."""
    if delay is None:
        return
    if delay <= 0:
        return
    time.sleep(delay)


def _get(url, *, timeout=10, allow_redirects=True, **kwargs):
    """Fuzzing requests go through the SSRF boundary, not around it.

    Every probe here is built from a dictionary word, so a target that answers
    ``302 -> http://169.254.169.254/`` would otherwise turn the *fuzzer* -- the
    fastest, highest-volume phase -- into an SSRF primitive. ``fetch_flagged``
    re-validates each hop and pins DNS.
    """
    if requests is None:
        return None, False
    headers = {"User-Agent": globals().get("USER_AGENT") or "ScriptSentry"}
    headers.update(kwargs.pop("headers", None) or {})
    return fetch_flagged(url, timeout=timeout, headers=headers,
                         allow_redirects=allow_redirects)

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

DIR_WORDLIST_SMALL = ["admin", "login", "dashboard", "api", "test", "dev", "backup",
                      "config", "uploads", "images", "static", "assets", "js", "css",
                      "includes", "private", "secure", "panel", "cpanel", "phpmyadmin",
                      "server-status", ".git", ".env", "robots.txt", "sitemap.xml",
                      "wp-admin", "wp-login.php", "administrator", "user", "users",
                      "account", "profile", "settings", "debug", "console", "manage",
                      "internal", "staging", "old", "new", "v1", "v2", "docs", "help",
                      "about", "contact", "search", "cart", "checkout", "payment"]

DIR_WORDLIST_MEDIUM = DIR_WORDLIST_SMALL + [
    "admin.php", "login.php", "index.php", "config.php", "info.php", "test.php",
    "db", "database", "sql", "backup.zip", "backup.tar.gz", "data", "files",
    "tmp", "temp", "logs", "log", "error", "errors", "cgi-bin", "bin", "lib",
    "src", "source", "code", "scripts", "script", "css", "js", "media", "content",
    "wp-content", "wp-includes", "wp-json", "xmlrpc.php", "readme.html",
    "LICENSE", "CHANGELOG", "README", "TODO", "notes", "private", "hidden",
    "secret", "secrets", "keys", "key", "token", "auth", "oauth", "sso",
    "signin", "signup", "register", "logout", "forgot", "reset", "verify",
    "download", "downloads", "export", "import", "upload", "uploads",
    "gallery", "blog", "news", "forum", "chat", "support", "ticket", "tickets",
    "crm", "erp", "hr", "payroll", "invoice", "invoices", "order", "orders",
    "product", "products", "category", "categories", "tag", "tags", "archive",
]

#: Only the thorough profile pays for this list. It used to be identical to
#: MEDIUM, so "thorough" bought a longer request budget for the same words --
#: it could not discover anything the cheap profile could not. These are the
#: paths that turn up on real compromised or half-retired deployments.
DIR_WORDLIST_LARGE = DIR_WORDLIST_MEDIUM + [
    "admin-old", "admin-backup", "admin1", "admin2", "adminarea", "admin_area",
    "administrator.php", "manage.php", "manager", "management", "backend", "back-end",
    "controlpanel", "control", "dashboard.php", "cp", "webadmin", "sysadmin",
    "db.php", "db.sql", "dump.sql", "database.sql", "backup.sql", "backup.rar",
    "backup.tar", "backup.7z", "backup-old", "backups", "bak", "old-site", "oldsite",
    "site-old", "website.zip", "www.zip", "public_html.zip", "html.zip", "src.zip",
    ".svn", ".hg", ".bzr", ".gitignore", ".git/config", ".git/logs/HEAD",
    ".env.local", ".env.production", ".env.backup", ".env.dev", ".env.example",
    "env", "env.js", "config.js", "config.json", "config.yml", "config.yaml",
    "settings.php", "settings.json", "secrets.json", "credentials", "credentials.json",
    "id_rsa", "id_rsa.pub", ".ssh", "authorized_keys", "passwords.txt", "passwd",
    "htpasswd", ".htpasswd", ".htaccess", "web.config", "crossdomain.xml",
    "clientaccesspolicy.xml", "swagger", "swagger.json", "swagger-ui", "swagger-ui.html",
    "openapi.json", "api-docs", "api/v1", "api/v2", "api/docs", "graphql", "graphiql",
    "actuator", "actuator/env", "actuator/health", "actuator/heapdump", "metrics",
    "health", "healthz", "status", "info", "version", "debug.log", "error.log",
    "access.log", "logs/error.log", "server.log", "phpinfo.php", "test.php",
    "info.php", "phpmyadmin/index.php", "pma", "mysql", "mysqladmin", "adminer.php",
    "adminer", "console", "jmx-console", "manager/html", "host-manager/html",
    "solr", "elasticsearch", "_search", "kibana", "grafana", "jenkins", "hudson",
    "gitlab", "nexus", "artifactory", "sonar", "prometheus", "zabbix", "nagios",
    "webmail", "mail", "roundcube", "squirrelmail", "exchange", "owa", "autodiscover",
    "vpn", "remote", "citrix", "rdweb", "fortinet", "ssl-vpn", "proxy", "squid",
    "cgi-bin/test.cgi", "cgi-bin/printenv", "cgi-bin/status", "shell", "cmd", "exec",
    "upload.php", "uploads.php", "filemanager", "elfinder", "ckeditor", "tinymce",
    "fckeditor", "kindeditor", "ueditor", "webdav", "dav", "fileserver", "ftp",
    "users.json", "user.json", "accounts", "accounts.json", "members", "staff",
    "intranet", "extranet", "portal", "portal/login", "sso/login", "oauth/token",
    "api/token", "api/keys", "api/users", "api/admin", "api/config", "api/status",
    "api/health", "api/debug", "rest", "soap", "wsdl", "service", "services",
    "services.wsdl", "jira", "confluence", "wiki", "redmine", "trac", "mantis",
    "phpmyadmin/setup", "setup", "install", "installer", "install.php", "upgrade",
    "update", "migrate", "maintenance", "tmp/", "temp/", "cache", "session", "sessions",
    "vendor", "node_modules", "composer.json", "package.json", "yarn.lock",
    "composer.lock", "Gemfile", "Gemfile.lock", "requirements.txt", "Dockerfile",
    "docker-compose.yml", "Makefile", "Procfile", "Vagrantfile", "terraform.tfstate",
]

def _dedupe(items):
    """Order-preserving unique pass.

    The medium list repeated ``css``, ``js``, ``private`` and ``uploads``,
    which spent four extra requests on paths already probed -- a real cost at
    the request cap on a paced scan.
    """
    seen, out = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


DIR_WORDLIST_SMALL = _dedupe(DIR_WORDLIST_SMALL)
DIR_WORDLIST_MEDIUM = _dedupe(DIR_WORDLIST_MEDIUM)
DIR_WORDLIST_LARGE = _dedupe(DIR_WORDLIST_LARGE)
DIR_WORDLIST_CAPS = {"fast": 200, "balanced": 500, "thorough": 1000}

PARAM_WORDLIST = ["id", "q", "query", "search", "name", "user", "username", "email",
                  "page", "p", "cat", "category", "type", "sort", "order", "filter",
                  "lang", "locale", "theme", "next", "redirect", "url", "return",
                  "continue", "dest", "file", "path", "dir", "action", "cmd", "exec",
                  "debug", "test", "mode", "view", "format", "output", "callback",
                  "jsonp", "token", "key", "api_key", "secret", "password", "pass"]


def _f(fid, title, severity, confidence, evidence, remediation, cwe="", owasp=""):
    return {"id": fid, "title": title, "severity": severity, "confidence": confidence,
            "evidence": evidence, "remediation": remediation, "cwe": cwe, "owasp": owasp,
            "phase": "fuzz"}


def cap_moves_work_not_results(wordlist: list[str], max_requests: int) -> list[str]:
    """Shorten a wordlist without dropping coverage at random.

    ``run_fuzz`` used to hand the fuzzer a wordlist longer than its own
    request cap, and ``fuzz_directories`` walked the list in order until the
    cap hit. Because the LARGE list starts with the same words as SMALL,
    "thorough" covered *less* than "balanced" (1000 slots shared by 349 words
    plus parameter probes, vs 500 for 133) -- the strongest profile could miss
    paths the weakest found.

    The cap should bound the *pass count* over the list, not truncate the
    list. This returns the full list when it fits; when it does not, it keeps
    the highest-value prefix so the outcome is deterministic and explainable
    rather than dependent on where the budget ran out.
    """
    if max_requests <= 0 or len(wordlist) <= max_requests:
        return list(wordlist)
    return list(wordlist[:max_requests])


#: Bodies that are a *directory index*, not a page that mentions one. The
#: anchored title plus relative links is what Apache/nginx/IIS put on an
#: autoindex page; matching bare "Index of" would flag documentation.
_DIR_LISTING = re.compile(r"(?is)<title>\s*index of\s+/", re.I)


def looks_like_directory_listing(body: str) -> bool:
    """True when a 200 body is an autoindex page.

    Apache and nginx both emit ``<title>Index of /path</title>`` followed by a
    table of parent-relative links; IIS emits an HTML directory listing with
    ``<pre><a href=``. A page that merely *says* "index of" in prose must not
    match, so the check is anchored on the title tag.
    """
    text = (body or "")[:20000]
    if _DIR_LISTING.search(text):
        return True
    return bool(re.search(r"(?is)<pre>\s*<a href=[\"'][^\"']+[\"']>", text))


def fuzz_directories(base_url: str, wordlist: list[str], timeout: int = 8,
                     max_requests: int = 500, cancel_check=None, progress=None,
                     delay: float | None = None) -> tuple[list[dict], list[dict]]:
    """Returns (hits, findings). Hits: [{path, status, length}]."""
    wordlist = cap_moves_work_not_results(wordlist, max_requests)
    hits, findings = [], []
    if requests is None:
        return hits, findings
    ok, _ = validate_public_url(base_url)
    if not ok:
        return hits, findings
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    # Baseline: two random paths to filter soft-404s. A catch-all SPA answers
    # 200 with the same body for every path; without this a scan "finds" the
    # whole wordlist. Length alone is too weak (dynamic nonces shift it), so
    # the baseline body is compared by similarity as well.
    baseline_len, baseline_body = 0, ""
    for _ in range(2):
        try:
            probe = "/sscan-nonexistent-" + uuid.uuid4().hex[:10]
            r, _ = _get(root + probe, timeout=timeout, allow_redirects=False)
            if r is None:
                continue
            if r.status_code == 200:
                baseline_len = baseline_len or len(r.content)
                baseline_body = baseline_body or r.text[:4000]
        except Exception:
            pass

    def _is_soft_404(body_text):
        """True when a 200 body is just the site's catch-all page.

        Compared on *normalised* text: a shell that echoes the requested path
        or a nonce is still the same page. Short bodies need a near-exact
        match (a 40-byte page shares most of its n-grams with any other short
        page, so a loose ratio would swallow real hits); longer pages get a
        small allowance for dynamic tokens.
        """
        if not baseline_body:
            return False
        def normalise(text):
            text = text[:4000].lower()
            text = re.sub(r"[a-f0-9]{8,}", " ", text)      # nonces, asset hashes
            text = re.sub(r"\s+", " ", text)
            return text
        candidate, baseline = normalise(body_text), normalise(baseline_body)
        if not baseline:
            return False
        if candidate == baseline:
            return True
        ratio = difflib.SequenceMatcher(None, candidate, baseline).ratio()
        threshold = 0.99 if max(len(candidate), len(baseline)) < 400 else 0.90
        return ratio > threshold

    count = 0
    for word in wordlist:
        if count >= max_requests:
            break
        if cancel_check and cancel_check():
            break
        count += 1
        if progress and count % 20 == 0:
            progress("fuzz", f"Directory fuzz: {count}/{len(wordlist)}",
                     min(1.0, count / max(1, min(len(wordlist), max_requests))))
        url = urljoin(root + "/", word)
        try:
            r, _ = _get(url, timeout=timeout, allow_redirects=False)
            if r is None:
                continue
            if r.status_code == 200 and _is_soft_404(r.text):
                continue
            if r.status_code in (200, 301, 302, 403) and len(r.content) != baseline_len:
                hits.append({"path": "/" + word, "status": r.status_code, "length": len(r.content)})
                if r.status_code == 200:
                    listing = looks_like_directory_listing(r.text)
                    if listing:
                        # An open index is a real, evidence-backed finding on
                        # its own: it enumerates the directory's contents to
                        # any visitor. The plan promised this check and it was
                        # never written, so "directory found" was the only
                        # signal and it said nothing about exposure.
                        findings.append(_f(
                            "dir_listing", f"Directory listing enabled: /{word}",
                            "MEDIUM", "high",
                            f"GET /{word} → 200, body is an autoindex page "
                            f"({len(r.content)} bytes)",
                            f"Disable autoindex / directory browsing on /{word}, "
                            f"or serve an index file.", "CWE-548", "A05:2021"))
                    sev = "MEDIUM" if word in ("admin", "backup", "config", "private", "secure") else "LOW"
                    findings.append(_f("fuzz_dir", f"Directory found: /{word} ({r.status_code})", sev, "medium",
                                       f"GET /{word} → {r.status_code} ({len(r.content)} bytes)",
                                       f"Review /{word}: restrict access or remove if not required.", "CWE-200", "A05:2021"))
                elif r.status_code == 403:
                    findings.append(_f("fuzz_dir_forbidden", f"Forbidden directory: /{word} (403)", "LOW", "medium",
                                       f"GET /{word} → 403",
                                       f"Confirm /{word} is intentionally restricted.", "CWE-200", "A05:2021"))
        except Exception:
            continue
        # Pacing is the caller's resolved limit, not a hardcoded guess: the
        # fuzz phase fires the most requests, so an operator's --rps has to
        # apply here or it applies nowhere. `_get` already waits per host
        # through safe_get; this keeps the loop honest when a caller has
        # explicitly resolved a slower interval.
        _pace(delay)
    return hits, findings


def discover_params(base_url: str, timeout: int = 8, cancel_check=None) -> tuple[list[dict], list[dict]]:
    hits, findings = [], []
    if requests is None:
        return hits, findings
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    canary = "sscanparam"
    for param in PARAM_WORDLIST:
        if cancel_check and cancel_check():
            break
        try:
            r, _ = _get(base + "?" + urlencode({param: canary}), timeout=timeout)
            if r is None:
                continue
            if canary in r.text:
                hits.append({"param": param, "reflected": True})
                findings.append(_f("fuzz_param", f"Parameter reflected: ?{param}=", "LOW", "medium",
                                   f"?{param}={canary} reflected in response",
                                   f"Ensure ?{param}= is validated and output-encoded.", "CWE-79", "A03:2021"))
        except Exception:
            continue
    return hits, findings


def parse_robots_sitemap(base_url: str, timeout: int = 8) -> tuple[list[str], list[dict]]:
    endpoints, findings = [], []
    if requests is None:
        return endpoints, findings
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    for path in ("/robots.txt", "/sitemap.xml"):
        try:
            r, _ = _get(root + path, timeout=timeout)
            if r is None:
                continue
            if r.status_code == 200:
                text = r.text
                if path == "/robots.txt":
                    for line in text.splitlines():
                        line = line.strip()
                        if line.lower().startswith("disallow:"):
                            p = line.split(":", 1)[1].strip()
                            if p and p != "/":
                                endpoints.append(p)
                                findings.append(_f("robots_disallow", f"robots.txt disallows: {p}", "INFO", "high",
                                                   f"Disallow: {p}", "Review disallowed paths for sensitive content.", "", ""))
                else:
                    for m in re.findall(r"<loc>(.*?)</loc>", text):
                        endpoints.append(m.strip())
        except Exception:
            continue
    return endpoints, findings


def run_fuzz(target: str, profile: str = "balanced", cancel_check=None, progress=None,
             delay: float | None = None) -> tuple[dict, list[dict]]:
    from core.recon import normalize_target
    url = normalize_target(target)
    findings: list[dict] = []

    wordlist = {"fast": DIR_WORDLIST_SMALL, "balanced": DIR_WORDLIST_MEDIUM,
                "thorough": DIR_WORDLIST_LARGE}.get(profile, DIR_WORDLIST_MEDIUM)
    max_req = DIR_WORDLIST_CAPS.get(profile, DIR_WORDLIST_CAPS["balanced"])

    if progress:
        progress("fuzz", "Directory fuzzing…", 0.0)
    hits, f = fuzz_directories(url, wordlist, max_requests=max_req, cancel_check=cancel_check,
                               progress=progress, delay=delay)
    findings.extend(f)

    if progress:
        progress("fuzz", "Parameter discovery…", 0.85)
    params, f = discover_params(url, cancel_check=cancel_check)
    findings.extend(f)

    if progress:
        progress("fuzz", "Robots/sitemap discovery…", 0.95)
    endpoints, f = parse_robots_sitemap(url)
    findings.extend(f)

    return {"target": target, "url": url, "directories": hits, "params": params,
            "endpoints": endpoints}, findings
