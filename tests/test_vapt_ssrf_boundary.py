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
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import url_policy, vuln_scanner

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
        self.assertIn("different host", detail.get("error", "").lower())

    def test_cors_check_refuses_the_same_way(self):
        transport = RedirectingTransport()
        with mock.patch.object(vuln_scanner, "requests", transport), \
                mock.patch.object(url_policy, "requests", transport):
            findings, detail = vuln_scanner.check_cors(PUBLIC, timeout=1)
        self.assertEqual([], findings)
        self.assertIn("different host", detail.get("error", "").lower())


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
