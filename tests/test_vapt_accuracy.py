"""Measured accuracy: recall, precision, and determinism.

Claims like "it finds the vulnerabilities" are untestable. These tests put the
tool against targets whose ground truth is *constructed*, so both directions can
be counted:

  * VULNERABLE -- eight planted flaws. Every one must be reported (recall).
  * HARDENED   -- the same eight fixed. Reporting any of them is a false
                  positive (precision).

This is deliberately end-to-end: it runs the same path the operator does
(``run_vapt``), against a real HTTP server, because the failure modes that
matter -- soft-404 handling, header parsing, severity assignment -- only appear
when real responses are parsed.

Host-level facts are excluded from precision scoring. A port scan against
127.0.0.1 truthfully reports sshd on 22 and rpcbind on 111; those are facts
about the machine, not defects in the web app under test, and counting them as
false positives would be as wrong as suppressing them.
"""
import http.server
import os
import socketserver
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

#: Planted flaw -> the finding id that must report it.
PLANTED = {
    "missing CSP": "missing_csp",
    "missing X-Frame-Options": "clickjacking",
    "missing X-Content-Type-Options": "missing_nosniff",
    "missing Referrer-Policy": "missing_referrer_policy",
    "missing Permissions-Policy": "missing_permissions_policy",
    "CORS wildcard": "cors_wildcard",
    "cookie without HttpOnly": "cookie_httponly",
    "exposed /.env": "sensitive_file",
}

#: The fuzz phase runs its own ground truth: an autoindex directory next to a
#: hard 404. Reported separately because it is discovered by the wordlist, not
#: by the fixed-path checks.
PLANTED_DIR = {"autoindex /backup": "dir_listing"}

#: Truthful observations about the *host* rather than the application.
HOST_LEVEL = {"open_port", "server_disclosure", "private_ip_exposed",
              "http_unreachable", "tls_not_offered", "tls_failure", "dns_failure"}


class _Vulnerable(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.rstrip("/") == "/backup":
            body = (b"<html><head><title>Index of /backup</title></head>"
                    b"<body><h1>Index of /backup</h1>"
                    b"<pre><a href=\"dump.sql\">dump.sql</a></pre></body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/.env":
            body = b"DB_PASSWORD=hunter2\nAPI_KEY=abc123\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html>hello</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        # deliberately absent: CSP, X-Frame-Options, X-Content-Type-Options,
        # Referrer-Policy, Permissions-Policy
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Hardened(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html>hello</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=()")
        self.send_header("Set-Cookie", "sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _CatchAll(http.server.BaseHTTPRequestHandler):
    """Answers 200 to every path -- the classic false-positive trap."""

    def do_GET(self):
        body = b"<html><body>Welcome to the app</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve(handler):
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


class AccuracyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        for handler in (_Vulnerable, _Hardened, _CatchAll):
            server, port = _serve(handler)
            cls.servers.append(server)
            setattr(cls, handler.__name__.strip("_").lower(), port)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def setUp(self):
        env = mock.patch.dict(os.environ, {
            "SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1",
            "SCRIPTSENTRY_CRAWL_DELAY_MS": "0",
            "SCRIPTSENTRY_RPS": "0",
        })
        env.start()
        self.addCleanup(env.stop)

    def _scan(self, port):
        from core.vapt_service import run_vapt
        return run_vapt(f"http://127.0.0.1:{port}", scan_type="vuln", profile="fast")

    def _app_ids(self, report):
        return {f["id"] for f in report["findings"]} - HOST_LEVEL

    # ---------------------------------------------------------------- recall
    def test_every_planted_flaw_is_reported(self):
        report = self._scan(self.vulnerable)
        ids = {f["id"] for f in report["findings"]}
        missed = [label for label, fid in PLANTED.items() if fid not in ids]
        self.assertEqual([], missed, f"recall gap: {missed}")

    # ------------------------------------------------------------- precision
    def test_a_hardened_target_yields_no_vulnerability_findings(self):
        report = self._scan(self.hardened)
        flagged = self._app_ids(report)
        self.assertEqual(set(), flagged,
                         f"false positives on a hardened target: {sorted(flagged)}")

    def test_an_exposed_directory_index_is_reported_and_a_404_is_not(self):
        """Autoindex is enumerable content, not just "a directory exists"."""
        from core.fuzzer import fuzz_directories
        hits, findings = fuzz_directories(f"http://127.0.0.1:{self.vulnerable}/",
                                          wordlist=["backup", "nothing-here"],
                                          max_requests=10)
        ids = {f["id"] for f in findings}
        self.assertIn(PLANTED_DIR["autoindex /backup"], ids,
                      f"exposed index missed; findings were {sorted(ids)}")
        self.assertEqual(["/backup"], [h["path"] for h in hits])

    def test_a_catch_all_target_is_not_reported_as_exposed_files(self):
        """200-on-everything must never become an exposure finding."""
        report = self._scan(self.catchall)
        ids = {f["id"] for f in report["findings"]}
        self.assertNotIn("sensitive_file", ids,
                         "a catch-all page was reported as an exposed file")

    def test_catch_all_also_does_not_invent_hidden_directories(self):
        from core.fuzzer import fuzz_directories
        hits, findings = fuzz_directories(f"http://127.0.0.1:{self.catchall}/",
                                          wordlist=["admin", "backup", ".git"],
                                          max_requests=10)
        self.assertEqual([], findings,
                         "a catch-all target produced directory findings")

    # ----------------------------------------------------------- determinism
    def test_repeated_scans_agree(self):
        """Two runs against an unchanged target must not disagree.

        A scanner whose finding set wobbles between runs cannot be used for
        regression tracking -- the history diff would report phantom changes.
        """
        first = self._scan(self.vulnerable)
        second = self._scan(self.vulnerable)
        self.assertEqual(self._app_ids(first), self._app_ids(second),
                         "the finding set is not deterministic")
        self.assertEqual(first["risk_score"], second["risk_score"])

    # ---------------------------------------------------------- no crashing
    def test_unreachable_targets_report_instead_of_raising(self):
        from core.vapt_service import run_vapt
        for target in ("http://127.0.0.1:1", "http://no-such-host-xyz.invalid"):
            # DNS failure is a controlled transport condition, not a dependency
            # on how quickly the CI network resolves .invalid.
            import socket
            from unittest.mock import patch
            original = socket.getaddrinfo
            def resolver(host, *args, _original=original, **kwargs):
                if host == "no-such-host-xyz.invalid":
                    raise socket.gaierror("controlled NXDOMAIN")
                return _original(host, *args, **kwargs)
            with patch("socket.getaddrinfo", side_effect=resolver):
                report = run_vapt(target, scan_type="vuln", profile="fast")
            self.assertIn("risk_score", report, f"{target} did not produce a report")

    # ------------------------------------------------------- severity honesty
    def test_severity_of_a_planted_flaw_matches_its_real_impact(self):
        """An exposed .env is high impact; a missing referrer policy is not."""
        report = self._scan(self.vulnerable)
        by_id = {f["id"]: f for f in report["findings"]}
        self.assertEqual("HIGH", by_id["sensitive_file"]["severity"])
        self.assertEqual("MEDIUM", by_id["missing_csp"]["severity"])
        self.assertEqual("LOW", by_id["missing_referrer_policy"]["severity"])


if __name__ == "__main__":
    unittest.main()
