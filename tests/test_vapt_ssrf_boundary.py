"""The VAPT scanners must exercise the same SSRF boundary as the JS analyzer.

``core.url_policy.safe_get`` is the hardened path: it validates every URL
*and every redirect hop*, and pins the resolved IP so the destination cannot
change between the check and the connection. The crawler and downloader use
it everywhere.

The VAPT scanners were written against plain ``requests``: they validate the
URL the operator typed and then call ``requests.get(..., allow_redirects=True)``.
The *initial* URL passes the boundary; the redirect target never gets checked.
A public target with an open redirect therefore walks the scanner into
``169.254.169.254`` (cloud metadata) or ``127.0.0.1`` -- and the report then
describes a host the operator was never authorized to touch.

The fake transport below models one detail of ``requests`` faithfully, because
it is the whole bug: when ``allow_redirects=True`` the library follows
``Location`` itself, so the caller never sees the intermediate hop and cannot
validate it. A transport that quietly ignored redirects would let the buggy
code look correct.
"""
import os
import socket
import socketserver
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import url_policy, vuln_scanner

class _QuietHandler(socketserver.BaseRequestHandler):
    """Minimal HTTP responder; enough for a banner grab and nothing more."""

    def handle(self):
        try:
            self.request.recv(256)
            self.request.sendall(b"HTTP/1.0 204 No Content\r\n\r\n")
        except Exception:
            pass

    def log_message(self, *args):
        pass


PUBLIC = "https://example.com/"
INTERNAL = "http://169.254.169.254/latest/meta-data/"


class FakeResponse:
    """Enough of ``requests.Response`` for a scanner check to reason about."""

    def __init__(self, status_code=200, headers=None, text="", url=PUBLIC):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text
        self.content = text.encode()
        self.url = url
        self.is_redirect = status_code in (301, 302, 303, 307, 308)

    def json(self):
        return {}

    def close(self):
        pass


class RedirectingTransport:
    """Models ``requests`` faithfully enough to expose the hole.

    The public host answers with a 302 whose ``Location`` is an internal
    address. ``allow_redirects=True`` makes the real library follow it, so the
    transport follows it too and records the address it reached.
    """

    def __init__(self):
        self.requested = []

    def _respond(self, url, follow, depth=0):
        self.requested.append(str(url))
        if str(url).startswith(PUBLIC.rstrip("/")):
            response = FakeResponse(302, {"Location": INTERNAL}, url=str(url))
            if follow and depth < 5:
                return self._respond(INTERNAL, follow, depth + 1)
            return response
        # Anything that is not the public target is "internal": a metadata
        # service answering 200 with a body that looks like a file.
        return FakeResponse(200, {"Server": "metadata"}, text="root:x:0:0", url=str(url))

    def get(self, url, *args, **kwargs):
        return self._respond(url, kwargs.get("allow_redirects", True))

    def head(self, url, *args, **kwargs):
        return self._respond(url, kwargs.get("allow_redirects", True))

    def request(self, method, url, *args, **kwargs):
        return self._respond(url, kwargs.get("allow_redirects", True))

    def Session(self):
        return _TransportSession(self)


class _TransportSession:
    """``safe_get`` closes its session; delegate requests to the transport."""

    def __init__(self, transport):
        self.transport = transport

    def get(self, url, *args, **kwargs):
        return self.transport.get(url, *args, **kwargs)

    def request(self, method, url, **kwargs):
        return self.transport.request(method, url, **kwargs)

    def close(self):
        pass


class ScannerCannotFollowRedirectInwardTest(unittest.TestCase):
    def setUp(self):
        # Hold the boundary closed: these tests must pass even when CI has the
        # private-target override enabled process-wide.
        self._env = mock.patch.dict(os.environ, {
            "SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "0",
            "SCRIPTSENTRY_CRAWL_DELAY_MS": "0",
        })
        self._env.start()
        self.addCleanup(self._env.stop)

    def _scan(self, transport, fn):
        """Run a scanner check with both transports pointed at the fake."""
        with mock.patch.object(vuln_scanner, "requests", transport), \
                mock.patch.object(url_policy, "requests", transport):
            return fn()

    def assert_never_reached_internal(self, transport):
        self.assertNotIn(
            INTERNAL, transport.requested,
            "a VAPT scanner followed a redirect into link-local space; the "
            "report would describe a host the operator never authorized",
        )

    def test_header_check_never_reaches_an_internal_redirect_target(self):
        transport = RedirectingTransport()
        self._scan(transport, lambda: vuln_scanner.check_security_headers(PUBLIC, timeout=1))
        self.assert_never_reached_internal(transport)

    def test_cors_check_never_reaches_an_internal_redirect_target(self):
        transport = RedirectingTransport()
        self._scan(transport, lambda: vuln_scanner.check_cors(PUBLIC, timeout=1))
        self.assert_never_reached_internal(transport)

    def test_sensitive_file_probe_never_reaches_an_internal_redirect(self):
        transport = RedirectingTransport()
        self._scan(transport, lambda: vuln_scanner.check_sensitive_files(PUBLIC, timeout=1))
        self.assert_never_reached_internal(transport)

    def test_http_method_probe_never_reaches_an_internal_redirect(self):
        transport = RedirectingTransport()
        self._scan(transport, lambda: vuln_scanner.check_http_methods(PUBLIC, timeout=1))
        self.assert_never_reached_internal(transport)

    def test_method_probe_uses_pinned_policy_transport_not_bare_requests(self):
        from core.url_policy import safe_get
        session = mock.Mock()
        session.request.return_value = FakeResponse(302, {"Location": INTERNAL})
        with mock.patch("core.url_policy.requests.Session", return_value=session), \
                mock.patch("core.url_policy._validate_and_pin",
                           return_value=(True, "", ("93.184.216.34",))) as check, \
                mock.patch("core.url_policy._pin_getaddrinfo", wraps=url_policy._pin_getaddrinfo) as pin:
            response = safe_get(PUBLIC, method="TRACE", timeout=1)
        self.assertEqual(response.status_code, 302)
        session.request.assert_called_once()
        self.assertEqual(session.request.call_args.args, ("TRACE", PUBLIC))
        self.assertFalse(session.request.call_args.kwargs["allow_redirects"])
        self.assertEqual(check.call_count, 1)
        pin.assert_called_once_with("example.com", ("93.184.216.34",))

    def test_reflected_xss_probe_never_reaches_an_internal_redirect(self):
        transport = RedirectingTransport()
        self._scan(transport, lambda: vuln_scanner.check_reflected_xss(PUBLIC, timeout=1))
        self.assert_never_reached_internal(transport)


class CrossHostRedirectIsNotAttributedTest(unittest.TestCase):
    """Defence in depth for the lab override.

    ``SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1`` relaxes the destination checks so
    an operator can scan their own network. It does *not* make every private
    host authorized: a lab target with an open redirect could still send the
    scanner to another private host. The response is then real, but reporting
    it against the authorized target would be wrong. The scanner must refuse
    and say why.
    """

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {
            "SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1",  # lab mode
            "SCRIPTSENTRY_CRAWL_DELAY_MS": "0",
        })
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_header_check_refuses_to_attribute_a_cross_host_response(self):
        transport = RedirectingTransport()
        with mock.patch.object(vuln_scanner, "requests", transport), \
                mock.patch.object(url_policy, "requests", transport):
            findings, detail = vuln_scanner.check_security_headers(PUBLIC, timeout=1)
        self.assertEqual([], findings,
                         "findings from a cross-host redirect must not be "
                         "attributed to the authorized target")
        # Either refusal is correct: the cross-host hop is rejected, and the
        # metadata destination is rejected one layer earlier. What must not
        # happen is a silent empty result with no explanation.
        reason = detail.get("error", "").lower()
        self.assertTrue("different host" in reason or "metadata" in reason,
                        f"refused without a stated reason: {reason!r}")

    def test_cors_check_refuses_the_same_way(self):
        transport = RedirectingTransport()
        with mock.patch.object(vuln_scanner, "requests", transport), \
                mock.patch.object(url_policy, "requests", transport):
            findings, detail = vuln_scanner.check_cors(PUBLIC, timeout=1)
        self.assertEqual([], findings)
        reason = detail.get("error", "").lower()
        self.assertTrue("different host" in reason or "metadata" in reason,
                        f"refused without a stated reason: {reason!r}")


class ReconAndFuzzCannotFollowRedirectInwardTest(unittest.TestCase):
    """The other two VAPT phases had the same hole as the scanners."""

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {
            "SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "0",
            "SCRIPTSENTRY_CRAWL_DELAY_MS": "0",
        })
        self._env.start()
        self.addCleanup(self._env.stop)

    def assert_never_reached_internal(self, transport):
        self.assertNotIn(
            INTERNAL, transport.requested,
            "a VAPT phase followed a redirect into link-local space",
        )

    def test_recon_fingerprint_never_reaches_an_internal_redirect(self):
        """Patch the transport only -- the code path must decide to be safe.

        Patching ``fetch_flagged`` would re-assert the fix instead of testing
        it: a reverted implementation calling plain ``requests`` would still
        pass, because the test handed it a safe fetcher.
        """
        from core import recon
        transport = RedirectingTransport()
        with mock.patch.object(recon, "requests", transport), \
                mock.patch.object(url_policy, "requests", transport):
            recon.http_fingerprint(PUBLIC, timeout=1)
        self.assert_never_reached_internal(transport)

    def test_fuzzer_never_reaches_an_internal_redirect(self):
        from core import fuzzer
        transport = RedirectingTransport()
        with mock.patch.object(url_policy, "requests", transport):
            fuzzer.fuzz_directories(PUBLIC, wordlist=["a", "b"], max_requests=2)
        self.assert_never_reached_internal(transport)


class RawSocketBoundaryTest(unittest.TestCase):
    """The port and TLS phases open raw sockets; the HTTP guard never sees them.

    This was a genuine hole, not a hypothetical: with the default settings the
    HTTP layer refused ``http://169.254.169.254`` ("Local and reserved network
    destinations are not allowed") while ``port_scan`` connected to it and read
    the cloud metadata service's banner back into the report. A scanner that
    refuses a destination over HTTP and then speaks to it over TCP has no
    boundary at all -- it has a preference.
    """

    def setUp(self):
        env = mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": ""})
        env.start()
        self.addCleanup(env.stop)

    def test_port_scan_refuses_the_metadata_address(self):
        from core import recon
        result = recon.port_scan("169.254.169.254", [80], timeout=0.2)
        self.assertEqual([], result["open"],
                         "the port phase connected to link-local space")
        self.assertEqual(0, result["scanned"],
                         "a refused destination must not report ports as checked")
        self.assertIn("metadata", result["skipped"])

    def test_port_scan_refuses_loopback_and_private_ranges(self):
        from core import recon
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "localhost", "[::1]"):
            with self.subTest(host=host):
                result = recon.port_scan(host, [80], timeout=0.05)
                self.assertEqual([], result["open"], f"{host} was scanned anyway")
                self.assertIn("reserved", result["skipped"])

    def test_full_recon_of_the_metadata_address_yields_no_port_findings(self):
        """End to end through run_recon, which is what an operator triggers."""
        from core import recon
        with mock.patch.object(recon, "dns_recon",
                               return_value={"host": "169.254.169.254", "ips": []}), \
                mock.patch.object(recon, "http_fingerprint",
                                  return_value={"error": "blocked by policy"}), \
                mock.patch.object(recon, "tls_inspection",
                                  return_value={"tls": False, "error": "refused"}):
            detail, findings = recon.run_recon("http://169.254.169.254", profile="fast")
        self.assertEqual([], detail["ports"]["open"])
        self.assertEqual([], [f for f in findings if f["id"] == "open_port"],
                         "an open_port finding was fabricated for a blocked host")

    def test_the_override_still_permits_authorized_private_scans(self):
        """Refusing private space must not break the documented test workflow."""
        from core import recon
        server = socketserver.TCPServer(("127.0.0.1", 0), _QuietHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        with mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            result = recon.port_scan("127.0.0.1", [port], timeout=1.0)
        self.assertEqual([port], [p["port"] for p in result["open"]],
                         "the explicit override no longer allows a local target")


class BannerFidelityTest(unittest.TestCase):
    """A banner must describe the service actually on the port."""

    def setUp(self):
        env = mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"})
        env.start()
        self.addCleanup(env.stop)

    def test_a_greeting_protocol_is_read_without_sending_http(self):
        """SSH/SMTP speak first; a blind ``HEAD`` used to garble them."""
        from core import recon
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        sent_by_client = []

        def greet():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                with conn:
                    conn.sendall(b"SSH-2.0-OpenSSH_9.2p1\r\n")
                    # Hold the connection open briefly so a client that also
                    # sends a probe has time to have it observed. Closing
                    # immediately would race the client's read and make an
                    # HTTP request look like "nothing happened".
                    try:
                        conn.settimeout(0.6)
                        sent_by_client.append(conn.recv(64))
                    except Exception:
                        sent_by_client.append(b"")
                    conn.close()

        threading.Thread(target=greet, daemon=True).start()
        result = recon.port_scan("127.0.0.1", [port], timeout=1.5)
        banner = result["open"][0]["banner"]
        self.assertTrue(banner.startswith("SSH-2.0"), f"banner was {banner!r}")
        deadline = time.time() + 2.0
        while not sent_by_client and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual([b""], sent_by_client,
                         "an HTTP request was sent to a server that greets first")

    def test_an_http_service_still_reports_its_status_line(self):
        from core import recon
        server = socketserver.TCPServer(("127.0.0.1", 0), _QuietHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        banner = recon.port_scan("127.0.0.1", [port], timeout=1.0)["open"][0]["banner"]
        self.assertTrue(banner.startswith("HTTP/"), f"banner was {banner!r}")


class RevalidationHelperTest(unittest.TestCase):
    """``fetch_flagged`` is the shared wrapper the scanners now use."""

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {
            "SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "0",
            "SCRIPTSENTRY_CRAWL_DELAY_MS": "0",
        })
        self._env.start()
        self.addCleanup(self._env.stop)

    def _fetch(self, response, allow_redirects=True):
        session = mock.Mock()
        # safe_get reuses one session across hops and passes allow_redirects
        # itself; the fake must not care how many hops happen, so one fixed
        # response is returned for every call.
        session.get.return_value = response
        with mock.patch.object(url_policy, "_resolved_addresses",
                               return_value=["93.184.216.34"]), \
                mock.patch.object(url_policy, "requests",
                                  mock.Mock(Session=mock.Mock(return_value=session))):
            return url_policy.fetch_flagged(PUBLIC, timeout=1,
                                            allow_redirects=allow_redirects)

    def test_flags_a_final_host_change(self):
        response, host_changed = self._fetch(FakeResponse(200, url="http://10.0.0.5/"),
                                             allow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(host_changed, "a different final host must be reported")

    def test_does_not_flag_a_same_host(self):
        _response, host_changed = self._fetch(FakeResponse(200, url=PUBLIC + "x"),
                                              allow_redirects=True)
        self.assertFalse(host_changed)

    def test_unfollowed_redirect_is_returned_as_is(self):
        """Open-redirect detection needs the raw 3xx, not the destination."""
        response, _ = self._fetch(FakeResponse(302, {"Location": "/elsewhere"},
                                               url=PUBLIC + "start"),
                                  allow_redirects=False)
        self.assertEqual(302, response.status_code)

    def test_unfollowed_redirect_does_not_flag_a_host_change(self):
        _response, host_changed = self._fetch(
            FakeResponse(302, {"Location": "/elsewhere"}, url=PUBLIC + "start"),
            allow_redirects=False)
        self.assertFalse(host_changed)


if __name__ == "__main__":
    unittest.main()


class MetadataEndpointTest(unittest.TestCase):
    """The cloud metadata service is out of scope even in lab mode.

    The private-target override exists so an authorized tester can scan an
    internal host. It was also the switch that made ``169.254.169.254``
    reachable -- so the one mode intended for safe lab work was the mode that
    could read the platform's IAM credentials. On this project, a scan of the
    metadata address with the override set returned the Firecracker API
    banner. Reaching an application is authorized; reaching the cloud
    platform underneath it is not, and no flag should widen that.
    """

    METADATA = ("169.254.169.254", "169.254.170.2", "100.100.100.200",
                "fd00:ec2::254", "metadata.google.internal")

    def test_metadata_addresses_are_refused_even_with_the_override(self):
        from core import url_policy
        with mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            for host in self.METADATA:
                with self.subTest(host=host):
                    ok, reason = url_policy.is_safe_destination(host)
                    self.assertFalse(ok, f"{host} was reachable in lab mode")
                    self.assertIn("metadata", reason)

    def test_the_http_layer_refuses_metadata_in_lab_mode(self):
        from core import url_policy
        with mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            ok, reason = url_policy.validate_public_url(
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/")
        self.assertFalse(ok)
        self.assertIn("metadata", reason)

    def test_a_scan_of_the_metadata_address_returns_no_credentials(self):
        """End to end: the recon phase must not report the service at all."""
        from core import recon
        with mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            detail, _findings = recon.run_recon("http://169.254.169.254", profile="fast")
        self.assertEqual([], detail["ports"]["open"],
                         "the port phase reached the cloud metadata service")
        self.assertIn("metadata", detail["ports"]["skipped"])

    def test_the_override_still_allows_private_lab_hosts(self):
        """The carve-out must not break the workflow the flag exists for."""
        from core import url_policy
        with mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            for host in ("127.0.0.1", "10.0.0.5", "192.168.1.10"):
                with self.subTest(host=host):
                    self.assertTrue(url_policy.is_safe_destination(host)[0],
                                    f"{host} should be scannable in lab mode")
