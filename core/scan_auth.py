"""Ephemeral, exact-origin credentials for native VAPT HTTP checks.

No login automation, refresh, external engine or JS-worker propagation. Config
is per call/context, never an environment variable or a persisted job field.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import quote, quote_plus, unquote, urljoin, urlsplit

_ACTIVE = contextvars.ContextVar("scriptsentry_scan_auth", default=None)
REDACTED = "[REDACTED]"


def origin(url):
    from core.engine_scope import canonical_host
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Invalid authentication origin")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ValueError("Invalid authentication port")
        return parsed.scheme, canonical_host(parsed.hostname), port
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid authentication origin") from exc


@dataclass(frozen=True, repr=False)
class ScanAuth:
    scope: tuple
    headers: tuple = field(repr=False)
    verify_url: str = field(repr=False)
    marker: str = field(repr=False)
    expected_status: int = 200

    def __repr__(self):
        return "ScanAuth(credentials=[REDACTED])"

    def scrub(self, value):
        """Redact configured values and common encoded echoes from output.

        This is defense in depth, not DLP for transformed/unknown server secrets.
        Authentication/Cookie/Set-Cookie header fields are dropped wholesale.
        """
        secrets = set()
        for key, text in self.headers:
            secrets.add(text)
            if key == "Authorization":
                secrets.add(text[7:])
            else:
                for cookie in text.split(";"):
                    if "=" in cookie:
                        secrets.add(cookie.partition("=")[2].strip())
        variants = set()
        for secret in secrets - {""}:
            variants.update((secret, quote(secret, safe=""), quote_plus(secret),
                             json.dumps(secret, ensure_ascii=True)[1:-1]))
        ordered = sorted(variants, key=len, reverse=True)

        def walk(item):
            if isinstance(item, str):
                for secret in ordered:
                    item = item.replace(secret, REDACTED)
                # New cookies from the application need not match input cookies.
                item = re.sub(r"(?im)\b(authorization|set-cookie|cookie)\s*:[^\r\n]*",
                              r"\1: [REDACTED]", item)
                return item
            if isinstance(item, dict):
                return {walk(str(k)): REDACTED if str(k).lower() in
                        {"authorization", "cookie", "set-cookie", "cookies"} else walk(v)
                        for k, v in item.items()}
            if isinstance(item, (list, tuple)):
                return [walk(v) for v in item]
            return item
        return walk(value)

    def validate_scope(self, url):
        if origin(url) != self.scope:
            raise ValueError("Authenticated request refused outside the configured origin")
        # Authentication secrets must not become job source URLs or query params.
        candidate = str(url)
        for _ in range(3):
            if self.scrub(candidate) != candidate:
                raise ValueError("Authentication credentials must not appear in URLs")
            decoded = unquote(candidate)
            if decoded == candidate:
                break
            candidate = decoded

    def verify(self, *, cancel_check=None, anonymous=False):
        """Verify a literal protected marker using bounded, unfollowed GETs."""
        from core.url_policy import read_response_text, safe_get
        if cancel_check and cancel_check():
            raise RuntimeError("Scan canceled")
        response = None
        try:
            with credential_scope(self, inject=not anonymous):
                response = safe_get(self.verify_url, timeout=10, max_redirects=0,
                                    cancel_check=cancel_check, stream=True)
                if response is None or response.status_code != self.expected_status:
                    return False
                body = read_response_text(response, max_bytes=256 * 1024)
                if cancel_check and cancel_check():
                    raise RuntimeError("Scan canceled")
                return body is not None and self.marker in body
        except Exception:  # noqa: BLE001 - do not expose transport credentials in exceptions
            if cancel_check and cancel_check():
                raise RuntimeError("Scan canceled") from None
            return False
        finally:
            if response is not None:
                response.close()


def prepare_auth(target, config, *, engines=None, modules=None):
    """Validate untrusted configuration without retaining secrets in errors."""
    if config is None:
        return None
    if not isinstance(config, dict) or set(config) - {"headers", "verify_path", "marker", "expected_status"}:
        raise ValueError("auth must contain headers, verify_path, marker and optional expected_status")
    from core.recon import normalize_target
    target = normalize_target(target)
    scope = origin(target)
    if scope[0] != "https":
        # Never put real credentials on public plain HTTP. Explicit lab mode is
        # allowed only for loopback, not arbitrary internal or public hosts.
        import ipaddress
        try:
            loopback = ipaddress.ip_address(scope[1]).is_loopback
        except ValueError:
            loopback = False
        from core.url_policy import _private_targets_allowed
        if not loopback or not _private_targets_allowed():
            raise ValueError("Authenticated scans require HTTPS (loopback HTTP lab override only)")
    if "nuclei" in (engines or []):
        raise ValueError("Authenticated Nuclei is not supported; choose native or native,nmap")
    if "js" in (modules or []):
        raise ValueError("Authenticated JS crawling is not supported; disable JS or use --scan-type vuln/fuzz/recon")
    headers = config.get("headers")
    if not isinstance(headers, dict) or not headers or len(headers) > 2:
        raise ValueError("auth.headers must contain Authorization and/or Cookie")
    normalized = {}
    for key, value in headers.items():
        if not isinstance(key, str) or key.lower() not in ("authorization", "cookie"):
            raise ValueError("Only Authorization: Bearer and Cookie credentials are supported")
        name = "Authorization" if key.lower() == "authorization" else "Cookie"
        if (name in normalized or not isinstance(value, str) or not 8 <= len(value) <= 8192
                or any(ord(c) < 32 or ord(c) > 126 for c in value)):
            raise ValueError("Invalid or duplicate authentication header")
        if name == "Authorization" and (not value.startswith("Bearer ") or not value[7:].strip()):
            raise ValueError("Authorization must use a non-empty Bearer token")
        if name == "Cookie" and any(not c.strip().partition("=")[0] or "=" not in c
                                    for c in value.split(";")):
            raise ValueError("Cookie must contain name=value pairs")
        normalized[name] = value
    path, marker = config.get("verify_path"), config.get("marker")
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or len(path) > 2048 or any(c.isspace() for c in path) or "#" in path or "\\" in path):
        raise ValueError("auth.verify_path must be an origin-relative protected path")
    if not isinstance(marker, str) or not 1 <= len(marker) <= 256 or "\x00" in marker:
        raise ValueError("auth.marker must be a non-empty literal marker (max 256 characters)")
    expected = config.get("expected_status", 200)
    if type(expected) is not int or not 200 <= expected < 300:
        raise ValueError("auth.expected_status must be a 2xx integer")
    verify_url = urljoin(target, path)
    auth = ScanAuth(scope, tuple(normalized.items()), verify_url, marker, expected)
    auth.validate_scope(target)
    auth.validate_scope(verify_url)
    return auth


def load_auth_file(path):
    """Local operator file, never a remote API path or a command-line secret."""
    try:
        with open(path, encoding="utf-8") as handle:
            if os.name == "posix" and os.fstat(handle.fileno()).st_mode & 0o077:
                raise ValueError("Authentication file must have owner-only permissions (chmod 600)")
            text = handle.read(16385)
        if len(text) > 16384:
            raise ValueError("Authentication file exceeds 16 KiB")
        return json.loads(text)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError("Could not read authentication JSON file") from None


@contextlib.contextmanager
def credential_scope(auth, *, inject=True):
    token = _ACTIVE.set((auth, inject) if auth is not None else None)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def current_auth():
    return _ACTIVE.get()


def request_headers(url, headers=None):
    active = current_auth()
    if active is None:
        return headers
    auth, inject = active
    auth.validate_scope(url)
    merged = {key: value for key, value in (headers or {}).items()
              if key.lower() not in ("authorization", "cookie")}
    if inject:
        merged.update(dict(auth.headers))
    return merged
