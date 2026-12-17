"""URL and response-safety helpers for ScriptSentry's local crawler.

The engine deliberately fetches attacker-controlled web applications.  That is
useful for a script inventory, but it also makes the local process an attractive
SSRF primitive if it blindly follows redirects or downloads arbitrary embedded
URLs.  This module keeps the crawler's network boundary in one place.
"""
from __future__ import annotations

import contextlib
import ipaddress
import os
import socket
import threading
import time
from typing import Iterable, Optional
from urllib.parse import urljoin, urlparse

try:
    import requests
except ImportError:  # pragma: no cover - paste-only installations
    requests = None


MAX_PAGE_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 5
_UNSAFE_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}

#: Cloud instance-metadata endpoints. These are *never* a legitimate scanning
#: target: reaching them returns the host's own IAM credentials, and the
#: operator's authorization covers an application, not the platform it runs on.
#:
#: They were reachable through the private-target override, which is the flag
#: a tester sets in order to scan an internal lab host -- so the one workflow
#: that is supposed to be safe in that mode was the credential-exfiltration
#: one. On this very project a scan of ``169.254.169.254`` with the override set
#: returned the Firecracker API banner. The override relaxes "is this address
#: private?", never "is this the metadata service?".
_METADATA_ADDRESSES = {
    "169.254.169.254",     # AWS / GCP / Azure / OpenStack IMDS
    "169.254.170.2",       # AWS ECS task metadata
    "100.100.100.200",     # Alibaba Cloud
    "fd00:ec2::254",       # AWS IMDS over IPv6
}


def _is_metadata_address(value: str) -> bool:
    host = (value or "").strip().strip("[]").rstrip(".").lower()
    try:
        address = ipaddress.ip_address(host)
        host = str(getattr(address, "ipv4_mapped", None) or address)
    except ValueError:
        # libc also accepts legacy IPv4 forms (decimal, octal, shortened).
        # Canonicalize these before the metadata comparison.
        with contextlib.suppress(OSError):
            host = socket.inet_ntoa(socket.inet_aton(host))
    if host in _METADATA_ADDRESSES:
        return True
    return host == "metadata.google.internal" or host == "metadata"


def _private_targets_allowed() -> bool:
    """True when the explicit development override is set.

    ``SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1`` exists so authorized testers can
    point the crawler at applications on a local network or a localhost
    service.  The top-level call sites (``analyzer_service``, ``server``)
    consult it, but the crawler itself re-validates every URL (including each
    redirect hop) inside ``safe_get``/``validate_public_url`` -- so the
    override must be honored here too, or private-target scans silently fail
    with zero files and a ``page_fetch: failed`` summary.
    """
    value = os.environ.get("SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS", "").strip().lower()
    return value in ("1", "true", "yes", "on")


def _unsafe_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _resolved_addresses(hostname: str) -> Iterable[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (OSError, socket.gaierror):
        return ()
    return {info[4][0] for info in infos if info and info[4]}


def is_safe_destination(host: str) -> tuple[bool, str]:
    """True when a *bare host* is an allowed network destination.

    ``validate_public_url`` guards HTTP requests; the port and TLS phases open
    raw sockets and therefore never pass through it. That asymmetry was a real
    hole: ``http://169.254.169.254`` was refused by the HTTP layer, but the
    port scan happily connected to it and read the cloud metadata service's
    banner. Every outbound socket in the engine has to clear the same
    boundary, not merely the ones that speak HTTP.

    Returns ``(ok, reason)`` in the same shape as ``validate_public_url`` so
    callers can report a skip the same way they report an error.
    """
    name = (host or "").strip().rstrip(".").lower()
    if not name:
        return False, "No host to connect to"
    name = name.strip("[]")
    if _is_metadata_address(name):
        return False, "Cloud instance-metadata endpoints are never scanned"
    if not _private_targets_allowed() and (name in _UNSAFE_HOSTNAMES or _unsafe_ip(name)):
        return False, "Local and reserved network destinations are not allowed"
    addresses = tuple(_resolved_addresses(name)) if not _is_ip_literal(name) else ()
    if any(_is_metadata_address(address) for address in addresses):
        return False, "Cloud instance-metadata endpoints are never scanned"
    if _private_targets_allowed():
        return True, ""
    if name in _UNSAFE_HOSTNAMES:
        return False, "Local and reserved network destinations are not allowed"
    if _unsafe_ip(name):
        return False, "Local and reserved network destinations are not allowed"
    if _is_ip_literal(name):
        return True, ""
    if any(_unsafe_ip(address) for address in addresses):
        return False, "The target resolves to a local or reserved network"
    return True, ""


def validate_public_url(url: str, *, resolve: bool = True, allowed_schemes=("http", "https")) -> tuple[bool, str]:
    """Validate a crawler URL and reject local/reserved network destinations.

    Host names are resolved before a request when possible.  A DNS lookup
    failure is not treated as a private address (the HTTP client will report a
    useful connection error); IP literals and known local names are always
    rejected.  Redirects are checked again by :func:`safe_get`.
    """
    try:
        parsed = urlparse(str(url or ""))
    except Exception:
        return False, "Malformed URL"
    if parsed.scheme.lower() not in allowed_schemes:
        return False, "Only http(s) URLs are supported"
    if not parsed.hostname:
        return False, "URL must include a hostname"
    if parsed.username or parsed.password:
        return False, "URLs containing credentials are not allowed"
    hostname = parsed.hostname.rstrip(".").lower()
    # The metadata carve-out comes *before* the override: an authorized test of
    # an internal application must still not be able to read the platform's
    # IAM credentials. This is a credential-exfiltration boundary, not a
    # politeness rule, so it is not something a lab flag should be able to
    # switch off.
    if _is_metadata_address(hostname):
        return False, "Cloud instance-metadata endpoints are never scanned"
    # The explicit development override relaxes only the *destination* checks
    # (private/reserved IPs and local hostnames).  Scheme, hostname and
    # credential rules stay enforced so the override cannot turn the crawler
    # into a credential-swallowing or non-http open proxy.
    if not _private_targets_allowed() and (hostname in _UNSAFE_HOSTNAMES or _unsafe_ip(hostname)):
        return False, "Local and reserved network destinations are not allowed"
    addresses = tuple(_resolved_addresses(hostname)) if resolve and not _is_ip_literal(hostname) else ()
    if any(_is_metadata_address(address) for address in addresses):
        return False, "Cloud instance-metadata endpoints are never scanned"
    if _private_targets_allowed():
        return True, ""
    if hostname in _UNSAFE_HOSTNAMES or _unsafe_ip(hostname):
        return False, "Local and reserved network destinations are not allowed"
    if resolve and any(_unsafe_ip(address) for address in addresses):
        return False, "The target resolves to a local or reserved network"
    return True, ""


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host or "")
        return True
    except ValueError:
        return False


def _pin_getaddrinfo(hostname: str, ips) -> callable:
    """Temporarily resolve ``hostname`` to the validated literals ``ips``.

    Returns the original ``socket.getaddrinfo`` for the caller to restore.
    The pin is scoped to the duration of one request (try/finally), and only
    rewrites lookups for this exact hostname, so other threads resolving
    other hosts are unaffected.

    Every validated address is chained into the result so the HTTP client
    keeps its usual try-in-order behaviour (e.g. IPv6 first, IPv4 fallback)
    without ever consulting DNS again for this host.
    """
    hostname = (hostname or "").rstrip(".").lower()
    ips = tuple(ips or ())
    original = socket.getaddrinfo

    def pinned(host, *args, **kwargs):
        if host and host.rstrip(".").lower() == hostname:
            records = []
            for ip in ips:
                records.extend(original(ip, *args, **kwargs))
            return records
        return original(host, *args, **kwargs)

    socket.getaddrinfo = pinned
    return original


def _validate_and_pin(url: str):
    """Validate ``url`` and resolve it exactly once; return ``(ok, reason, ips)``.

    ``ips`` is the tuple of public IP literals the request is allowed to
    connect to, or None for IP-literal targets (nothing to rebind) and for
    unresolvable hostnames (the HTTP client will surface the connection
    error).  Using one resolution for both the safety check and the
    connection closes the DNS-rebinding window: the check and the socket
    can no longer see two different answers.
    """
    ok, reason = validate_public_url(url, resolve=False)
    if not ok:
        return False, reason, None
    hostname = (urlparse(url).hostname or "").rstrip(".").lower()
    if not hostname or _is_ip_literal(hostname):
        return True, "", None
    addresses = sorted(_resolved_addresses(hostname))
    if not addresses:
        return True, "", None
    if any(_is_metadata_address(address) for address in addresses):
        return False, "Cloud instance-metadata endpoints are never scanned", None
    if not _private_targets_allowed() and any(_unsafe_ip(address) for address in addresses):
        return False, "The target resolves to a local or reserved network", None
    return True, "", tuple(addresses)


# ---------------------------------------------------------------------------
# Request pacing: an optional per-host minimum interval between requests.
# Off by default (SCRIPTSENTRY_CRAWL_DELAY_MS=0 / SCRIPTSENTRY_RPS unset).
# safe_get is the single choke point for every network fetch (pages, scripts,
# source maps), so the limit applies to the whole scan -- recon, vuln, fuzz and
# JS -- not just one phase.
#
# Two ways to express the same limit, because operators think in both:
#   SCRIPTSENTRY_RPS=2              -> at most 2 requests/second per host
#   SCRIPTSENTRY_CRAWL_DELAY_MS=500 -> at least 500ms between requests
# A VAPT scan whose fuzzer runs 500 requests at 20/s will knock over a small
# production host; the answer has to be reachable without editing source.
# ---------------------------------------------------------------------------

_DELAY_LOCK = threading.Lock()
_LAST_REQUEST = {}

#: Never go faster than this, however the limit is written. "0 delay" once the
#: operator asks for pacing is a footgun: a typo (--rps 999999) would flood the
#: target while appearing to be rate-limited.
MIN_REQUEST_INTERVAL = 0.005


def rps_to_interval(rps):
    """Requests/second -> seconds between requests (0 and None mean unlimited)."""
    try:
        value = float(rps)
    except (TypeError, ValueError):
        return 0.0
    if value <= 0:
        return 0.0
    return max(MIN_REQUEST_INTERVAL, 1.0 / value)


def _env_float(name):
    try:
        return float(os.environ.get(name, "") or 0)
    except (TypeError, ValueError):
        return 0.0


def crawl_delay_seconds():
    """The effective per-host interval, in seconds.

    An explicit millisecond delay wins over an RPS budget: it is the more
    precise instruction, and a config that sets both should not be a surprise.
    """
    try:
        millis = _env_float("SCRIPTSENTRY_CRAWL_DELAY_MS")
    except (TypeError, ValueError):
        millis = 0.0
    if millis > 0:
        return millis / 1000.0
    return rps_to_interval(_env_float("SCRIPTSENTRY_RPS"))


#: Per-scan override. A concurrent engine can run several scans at once, each
#: with its own limit, so this cannot live in os.environ. The VAPT phases are
#: single-threaded within a job, which makes a thread-local the right scope:
#: the dashboard's job thread carries its own pacing and cannot leak it into
#: another job running in a different thread.
_SCAN_DELAY = threading.local()


def set_scan_delay(delay):
    """Pin the pacing for the current thread (``None`` restores the env)."""
    _SCAN_DELAY.seconds = None if delay is None else max(0.0, float(delay))


def scan_delay():
    """The thread's pinned delay, or ``None`` when it has not been set."""
    return getattr(_SCAN_DELAY, "seconds", None)


def reset_politeness():
    """Forget per-host timestamps (tests, and a fresh scan in a long process)."""
    with _DELAY_LOCK:
        _LAST_REQUEST.clear()
    set_scan_delay(None)


def politeness_wait(url, *, delay=None):
    """Sleep so this request honors the per-host interval.

    ``delay`` overrides the environment, so a caller that already resolved the
    limit (the scan profiles do) does not pay an env lookup per request.
    """
    if delay is None:
        delay = scan_delay()
    if delay is None:
        delay = crawl_delay_seconds()
    delay = float(delay or 0)
    if delay <= 0:
        return
    try:
        host = urlparse(str(url)).netloc
    except Exception:
        return
    if not host:
        return
    with _DELAY_LOCK:
        now = time.monotonic()
        # `time.monotonic()` is uptime on Linux, so it can legitimately be near
        # zero on a freshly-booted machine. Defaulting "no previous request" to
        # 0.0 would then look like a request that just happened and make the
        # very first request sleep a full interval. Track absence explicitly.
        if host not in _LAST_REQUEST:
            _LAST_REQUEST[host] = now
            return
        wait = _LAST_REQUEST[host] + delay - now
        _LAST_REQUEST[host] = now + max(0.0, wait)
    if wait > 0:
        time.sleep(min(wait, 30.0))


def safe_get(url: str, *, timeout=15, headers=None, max_redirects=MAX_REDIRECTS, cancel_check=None,
             method="GET", **kwargs):
    """GET a public URL without following an unsafe redirect.

    The returned object is a normal ``requests.Response``.  Callers decide how
    much of the body to read; this function only enforces the URL boundary.

    Each hop is validated and resolved *once*; the request is pinned to the
    validated IP so the destination cannot change between the check and the
    connection (DNS rebinding).

    ``cancel_check`` (a zero-argument callable returning a truthy value once
    the scan is cancelled) makes the request abortable: a quiet watcher thread
    closes the underlying session the moment cancellation is signalled, so a
    slow page or a stalled download stops waiting instead of holding the cancel
    button hostage until ``timeout`` expires.
    """
    if requests is None:
        return None
    method = str(method).upper()
    if method not in ("GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"):
        raise ValueError("Unsupported policy request method")
    # Method probes must return the original response without replaying a
    # state-changing verb on a redirect target. Validation/pinning/pacing are
    # still identical to GET, unlike the old bare requests.request path.
    if method != "GET":
        max_redirects = 0
    politeness_wait(url)
    current = str(url)
    session = requests.Session()
    from core.scan_auth import current_auth, request_headers
    authenticated = current_auth() is not None
    if authenticated:
        # Authenticated scans must not inherit netrc credentials or ambient
        # proxies, and must verify HTTPS even if a caller asks otherwise.
        session.trust_env = False
        for option in ("auth", "cookies", "proxies", "cert"):
            if option in kwargs:
                session.close()
                raise ValueError("Per-request credential/proxy overrides are disabled for authenticated scans")
        if "verify" in kwargs and kwargs["verify"] is not True:
            session.close()
            raise ValueError("TLS verification cannot be disabled for authenticated scans")
        kwargs["verify"] = True
    stop_watch = threading.Event()

    def send(current, **options):
        if method == "GET":
            return session.get(current, **options)
        return session.request(method, current, **options)

    def _watch():
        while not stop_watch.wait(0.1):
            if cancel_check and cancel_check():
                with contextlib.suppress(Exception):
                    session.close()
                return

    watcher = None
    if cancel_check:
        watcher = threading.Thread(target=_watch, name="scriptsentry-cancel-watch", daemon=True)
        watcher.start()
    # `max_redirects=0` means "do not follow at all": return the first
    # response, 3xx or not. Open-redirect detection needs exactly that -- the
    # raw Location header of the target, with no second hop to validate.
    # A positive budget keeps the original contract: follow up to N and raise
    # "Too many redirects" beyond it.
    hops = max(0, int(max_redirects))
    try:
        for _hop in range(hops + 1):
            if cancel_check and cancel_check():
                raise ValueError("Request cancelled")
            hop_headers = request_headers(current, headers)
            valid, reason, pinned_ips = _validate_and_pin(current)
            if not valid:
                raise ValueError(reason)
            if pinned_ips is None:
                response = send(
                    current,
                    timeout=timeout,
                    headers=hop_headers,
                    allow_redirects=False,
                    **kwargs,
                )
            else:
                hostname = (urlparse(current).hostname or "").rstrip(".").lower()
                original = _pin_getaddrinfo(hostname, pinned_ips)
                try:
                    response = send(
                        current,
                        timeout=timeout,
                        headers=hop_headers,
                        allow_redirects=False,
                        **kwargs,
                    )
                finally:
                    socket.getaddrinfo = original
            if response.is_redirect or response.status_code in (301, 302, 303, 307, 308):
                if hops == 0:
                    return response
                location = response.headers.get("Location")
                response.close()
                if not location:
                    return response
                current = urljoin(current, location)
                continue
            return response
    finally:
        stop_watch.set()
        session.close()
    raise ValueError("Too many redirects")


def _host_key(url: str) -> str:
    """Host identity for "did this request leave the target?" comparisons."""
    try:
        return (urlparse(str(url)).hostname or "").rstrip(".").lower()
    except Exception:
        return ""


def fetch_flagged(url: str, *, allow_redirects: bool = True, **kwargs):
    """Fetch through the SSRF boundary, reporting a host change.

    ``safe_get`` already validates every hop and pins DNS. This wrapper exists
    because the VAPT scanners need to *know* whether a redirect moved the
    request to a different host: a finding observed on another host is not a
    finding about the target, and silently reporting one mislabels the
    evidence at hand-off time.

    Returns ``(response, host_changed)``. ``host_changed`` is False when the
    request was never followed (``allow_redirects=False``), so a scanner that
    wants the raw 3xx for open-redirect detection still gets it -- unfollowed,
    and therefore without a destination to fear.
    """
    kwargs.pop("allow_redirects", None)
    if not allow_redirects:
        # Open-redirect detection needs the raw 3xx *of the target*. Safe to
        # return unfollowed: the boundary still validates the URL we request,
        # and not following means there is no destination to reach.
        return safe_get(url, max_redirects=0, **kwargs), False
    response = safe_get(url, **kwargs)
    if response is None:
        return None, False
    final_url = getattr(response, "url", None) or url
    return response, _host_key(final_url) != _host_key(url)


def read_response_text(response, *, max_bytes=MAX_PAGE_BYTES) -> Optional[str]:
    """Read at most ``max_bytes`` from a response and decode it safely."""
    if response is None:
        return None
    try:
        chunks = []
        total = 0
        for chunk in response.iter_content(chunk_size=64 * 1024):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        raw = b"".join(chunks)
        encoding = getattr(response, "encoding", None) or "utf-8"
        return raw.decode(encoding, errors="replace")
    except Exception:
        # Small mocked responses and a few custom transports only expose text.
        # Bound the fallback too: read at most max_bytes+1 from the raw stream
        # instead of letting response.text materialise an unbounded body.
        try:
            raw = getattr(response, "raw", None)
            if raw is not None and hasattr(raw, "read"):
                chunk = raw.read(max_bytes + 1)
                if chunk is None or len(chunk) > max_bytes:
                    return None
                encoding = getattr(response, "encoding", None) or "utf-8"
                return chunk.decode(encoding, errors="replace")
            text = str(response.text)
            return text if len(text.encode("utf-8", errors="ignore")) <= max_bytes else None
        except Exception:
            return None
    finally:
        with contextlib.suppress(Exception):
            response.close()
