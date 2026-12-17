"""VAPT engine + API contract tests (Phase 5 of the VAPT build).

These test the *wiring*, not the internet: every network-touching check is
either pointed at a loopback HTTP server (allowed in tests via
SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS) or is a pure function. What must hold:

  * the orchestrator runs the requested modules in canonical order,
  * cancel between phases actually stops the pipeline,
  * the consolidated report always carries counts/score/verdict/summary,
  * every export format renders without raising on that report,
  * the API validates input and 401s without the pairing token,
  * the static UI is served and the root page is the VAPT console.
"""
import json
import os
import threading
import sys
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

os.environ.setdefault("SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS", "1")


class _AutoindexHandler(BaseHTTPRequestHandler):
    """Serves an Apache-style autoindex under /backup, 404 everywhere else."""

    def do_GET(self):
        if self.path.rstrip("/") == "/backup":
            body = (b"<html><head><title>Index of /backup</title></head>"
                    b"<body><h1>Index of /backup</h1></body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def log_message(self, *args):
        pass

from core import vapt_report, vapt_service  # noqa: E402


class _Target(BaseHTTPRequestHandler):
    """A tiny local web app with the flaws the scanners should notice."""

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        body = b"<html><body><a href='/'>home</a></body></html>"
        self.send_response(200)
        # Deliberately weak: no CSP/HSTS, server banner, permissive cookie.
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "TestServer/1.0")
        self.send_header("Set-Cookie", "session=abc; Path=/")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()

    def do_OPTIONS(self):
        self.do_GET()


class _Soft404Target(BaseHTTPRequestHandler):
    """Catch-all SPA: every path answers 200 with the same app shell.

    This is what produced a wall of false positives before the signature and
    similarity checks: ``/.env`` "exposed", every wordlist entry "found".
    """

    SHELL = b"<html><head><title>App</title></head><body><div id=root></div></body></html>"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(self.SHELL)))
        self.end_headers()
        self.wfile.write(self.SHELL)

    do_POST = do_GET


class _ServerMixin:
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
        cls.port = cls.httpd.server_address[1]
        cls.target = f"http://127.0.0.1:{cls.port}/"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()


class TlsInspectionTest(unittest.TestCase):
    """TLS inspection must decode a presented cert with verification disabled.

    Regression: an unverified ``ssl`` context (which is what an inspector
    needs, so a broken or self-signed chain is still readable) returns an
    EMPTY ``getpeercert()`` on Python 3.10+, which silently turned every
    certificate check — expiry, self-signed, issuer — into a no-op.
    """

    @classmethod
    def setUpClass(cls):
        import shutil
        import socket as _socket
        import ssl as _ssl
        import subprocess
        import tempfile
        import threading as _threading

        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl not installed")
        cls.tmp = tempfile.mkdtemp()
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", f"{cls.tmp}/k.pem", "-out", f"{cls.tmp}/c.pem",
             "-days", "4", "-nodes", "-subj", "/CN=localhost/O=ScriptSentry Test"],
            check=True, capture_output=True)
        cls.ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        cls.ctx.load_cert_chain(f"{cls.tmp}/c.pem", f"{cls.tmp}/k.pem")
        cls.srv = _socket.socket()
        cls.srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        cls.srv.bind(("127.0.0.1", 0))
        cls.srv.listen(5)
        cls.port = cls.srv.getsockname()[1]

        def serve():
            while True:
                try:
                    conn, _ = cls.srv.accept()
                except OSError:
                    return
                try:
                    with cls.ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        tls_conn.recv(1)
                except Exception:
                    pass

        _threading.Thread(target=serve, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.close()

    def test_certificate_fields_are_decoded(self):
        from core.recon import tls_inspection
        result = tls_inspection("127.0.0.1", self.port, timeout=5)
        self.assertTrue(result["tls"], result.get("error"))
        self.assertTrue(result["protocol"].startswith("TLS"))
        self.assertEqual("localhost", result["cert"]["subject"])
        self.assertIn("ScriptSentry", result["cert"]["issuer"])
        self.assertIsNotNone(result["cert"]["days_until_expiry"])
        self.assertLessEqual(result["cert"]["days_until_expiry"], 4)
        self.assertTrue(result["cert"]["self_signed"])

    def test_self_signed_certificate_is_a_finding(self):
        from core.recon import run_recon
        _detail, findings = run_recon(
            f"https://127.0.0.1:{self.port}", profile="fast")
        ids = {f["id"] for f in findings}
        self.assertIn("self_signed_cert", ids)
        finding = next(f for f in findings if f["id"] == "self_signed_cert")
        self.assertEqual("CWE-295", finding["cwe"])


class OrchestratorTest(_ServerMixin, unittest.TestCase):
    def test_scan_types_resolve_to_expected_modules(self):
        self.assertEqual(vapt_service.resolve_modules("full", None),
                         ["recon", "vuln", "fuzz", "js"])
        self.assertEqual(vapt_service.resolve_modules("recon", None), ["recon"])
        self.assertEqual(vapt_service.resolve_modules("vuln", None), ["recon", "vuln"])
        self.assertEqual(vapt_service.resolve_modules("fuzz", None), ["recon", "fuzz"])
        self.assertEqual(vapt_service.resolve_modules("js", None), ["js"])

    def test_explicit_modules_keep_pipeline_order(self):
        self.assertEqual(vapt_service.resolve_modules("full", ["js", "recon"]),
                         ["recon", "js"])
        # Unknown names are dropped rather than crashing the scan.
        self.assertEqual(vapt_service.resolve_modules("full", ["bogus"]), [])

    def test_progress_reports_every_phase_of_a_recon_scan(self):
        seen = []
        report = vapt_service.run_vapt(
            self.target, scan_type="recon", profile="fast",
            progress=lambda phase, label: seen.append(phase))
        self.assertIn("recon", seen)
        self.assertIn("report", seen)
        self.assertEqual(report["modules"], ["recon"])
        self.assertIsInstance(report["recon"], dict)

    def test_phase_plan_spans_zero_to_one_hundred_per_module_set(self):
        for modules in (["recon"], ["recon", "vuln"], ["recon", "vuln", "fuzz", "js"]):
            plan = vapt_service.phase_plan(modules)
            self.assertAlmostEqual(plan[modules[0]][0], 0.0)
            self.assertAlmostEqual(plan["report"][1], 100.0)
            # Slices are contiguous and never overlap.
            ordered = [plan[m] for m in modules] + [plan["report"]]
            for (_, end), (start, _) in zip(ordered, ordered[1:], strict=False):
                self.assertAlmostEqual(end, start)

    def test_progress_percentages_are_monotonic_across_the_whole_run(self):
        seen = []
        vapt_service.run_vapt(
            self.target, scan_type="recon", profile="fast",
            progress=lambda phase, label, pct: seen.append((phase, pct)))
        percentages = [pct for _, pct in seen]
        self.assertEqual(percentages, sorted(percentages),
                         "the progress bar must never go backwards")
        self.assertEqual(seen[-1][0], "report")
        self.assertAlmostEqual(seen[-1][1], 100.0)

    def test_two_argument_progress_callback_still_works(self):
        """Older embedders pass (phase, message); arity is respected."""
        seen = []
        vapt_service.run_vapt(self.target, scan_type="recon", profile="fast",
                              progress=lambda phase, label: seen.append(phase))
        self.assertIn("recon", seen)

    def test_cancel_between_phases_raises(self):
        calls = {"n": 0}

        def cancel_check():
            calls["n"] += 1
            return calls["n"] > 1  # let recon start, stop before the next phase

        with self.assertRaises(RuntimeError) as ctx:
            vapt_service.run_vapt(self.target, scan_type="vuln", profile="fast",
                                  cancel_check=cancel_check)
        self.assertIn("cancel", str(ctx.exception).lower())

    def test_report_shape_contract(self):
        report = vapt_service.run_vapt(self.target, scan_type="recon", profile="fast")
        for key in ("target", "scan_type", "profile", "risk_score", "risk",
                    "verdict", "counts", "findings", "executive_summary",
                    "recon", "vuln", "fuzz", "generated_at"):
            self.assertIn(key, report, f"report is missing {key}")
        self.assertGreaterEqual(report["risk_score"], 0)
        self.assertLessEqual(report["risk_score"], 100)
        for severity in ("critical", "high", "medium", "low"):
            self.assertIn(severity, report["counts"])
        self.assertIsInstance(report["findings"], list)
        for finding in report["findings"]:
            for key in ("id", "title", "severity", "confidence"):
                self.assertIn(key, finding)

    def test_low_hanging_fruit_is_detected_on_the_local_target(self):
        report = vapt_service.run_vapt(self.target, scan_type="vuln", profile="fast")
        ids = {f["id"] for f in report["findings"]}
        # The test server sends a permissive CORS header and no CSP.
        self.assertTrue(ids & {"cors_wildcard", "cors_credentials", "missing_csp",
                               "server_disclosure"},
                        f"expected at least one header/CORS finding, got {sorted(ids)}")

    def test_findings_are_deduplicated_and_phased(self):
        report = vapt_service.run_vapt(self.target, scan_type="vuln", profile="fast")
        keys = [(f.get("id"), f.get("evidence")) for f in report["findings"]]
        self.assertEqual(len(keys), len(set(keys)), "duplicate findings survived dedupe")
        for finding in report["findings"]:
            self.assertIn(finding.get("phase"), ("recon", "vuln", "fuzz", "js"))


class FalsePositiveTest(unittest.TestCase):
    """A 200 is not evidence. These are the two ways that rule was broken."""

    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Soft404Target)
        cls.target = f"http://127.0.0.1:{cls.httpd.server_address[1]}/"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_soft_404_shell_is_not_a_sensitive_file(self):
        from core.vuln_scanner import check_sensitive_files
        findings, detail = check_sensitive_files(self.target)
        self.assertEqual([], findings,
                         "a catch-all 200 page must not be reported as an exposed file")
        self.assertEqual([], detail.get("hits", []))
        # The probes still ran, and the report can show why they were rejected.
        self.assertTrue(detail.get("soft_404_rejected"))

    def test_public_files_are_never_findings(self):
        from core.vuln_scanner import PUBLIC_FILES, SENSITIVE_FILE_PATHS
        self.assertFalse(PUBLIC_FILES & set(SENSITIVE_FILE_PATHS),
                         "robots.txt / sitemap.xml are public, not exposures")

    def test_soft_404_shell_is_not_a_directory_hit(self):
        from core.fuzzer import fuzz_directories
        hits, findings = fuzz_directories(
            self.target, ["admin", "backup", "config"], max_requests=3)
        self.assertEqual([], findings,
                         "a catch-all SPA must not turn every wordlist entry into a finding")

    def test_real_directory_next_to_a_soft_404_is_still_found(self):
        """The tightened soft-404 rule must not hide a genuine hit.

        Short pages share most of their text, so an over-eager similarity
        threshold silently deleted real directories. This target serves a
        catch-all shell *and* one real page.
        """
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Mixed(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path.startswith("/admin"):
                    body = b"<html><body>admin panel</body></html>"
                else:
                    body = b"<html><body><div id=root></div></body></html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Mixed)
        target = f"http://127.0.0.1:{httpd.server_address[1]}/"
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            from core.fuzzer import fuzz_directories
            hits, findings = fuzz_directories(
                target, ["admin", "backup", "config"], max_requests=3)
            paths = {h["path"] for h in hits}
            self.assertIn("/admin", paths, "a real page was mistaken for the shell")
            self.assertNotIn("/backup", paths, "soft-404 shell counted as a hit")
            self.assertEqual(1, len(findings))
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_real_env_exposure_still_is_a_finding(self):
        """The signature check must not silence genuine exposures."""
        import re
        from core.vuln_scanner import SENSITIVE_FILE_SIGNATURES
        pattern, _ = SENSITIVE_FILE_SIGNATURES["/.env"]
        self.assertTrue(re.search(pattern, "AWS_KEY=AKIA123\nDB_URL=postgres://x"))


class HistoryRecordingTest(unittest.TestCase):
    """A VAPT report must record its findings, not zero of them.

    ``core.history._finding_rows`` walks the JS analyzer's per-file shape
    (``{file: {"findings": [...]}}``). A consolidated VAPT report is one flat
    list, so every scan recorded ``findings_total = 0``: history said
    "0 finding(s)" for an 11-finding scan and diffing could never report a
    regression. These pin the flat shape and fingerprint stability.
    """

    def _report(self, findings):
        return {"target": "https://example.com", "scan_type": "full",
                "profile": "balanced", "findings": findings,
                "risk_score": 40, "verdict": "MEDIUM"}

    def _finding(self, fid="missing_csp", evidence="header absent"):
        return {"id": fid, "title": "No Content-Security-Policy",
                "severity": "HIGH", "confidence": "high",
                "evidence": evidence, "phase": "vuln"}

    def test_findings_are_recorded(self):
        from core.history import _finding_rows
        rows = _finding_rows(self._report([self._finding(), self._finding("cors_wildcard")]))
        self.assertEqual(2, len(rows))
        ids = {row["finding_id"] for _fp, row in rows}
        self.assertEqual({"missing_csp", "cors_wildcard"}, ids)
        for _fp, row in rows:
            self.assertEqual("HIGH", row["severity"])
            self.assertEqual(0, row["observation"])

    def test_fingerprint_is_stable_and_order_independent(self):
        from core.history import _finding_rows
        one = [fp for fp, _ in _finding_rows(self._report([self._finding(), self._finding("cors_wildcard")]))]
        two = [fp for fp, _ in _finding_rows(
            self._report([self._finding("cors_wildcard"), self._finding()]))]
        self.assertEqual(set(one), set(two), "re-running a scan must not look like new findings")

    def test_a_new_finding_produces_exactly_one_new_fingerprint(self):
        from core.history import _finding_rows
        before = {fp for fp, _ in _finding_rows(self._report([self._finding()]))}
        after = {fp for fp, _ in _finding_rows(
            self._report([self._finding(), self._finding("weak_tls", "TLSv1")]))}
        self.assertEqual(1, len(after - before), "a regression must be visible in the diff")

    def test_js_analyzer_shape_still_works(self):
        """The per-file branch must not regress: both shapes share one store."""
        from core.history import _finding_rows
        js_results = {"app.js": {"loc_id": "app.js", "findings": [
            {"id": "dom_xss", "title": "DOM XSS", "severity": "HIGH",
             "confidence": "medium", "sink": "innerHTML"}]}}
        rows = _finding_rows(js_results)
        self.assertEqual(1, len(rows))
        self.assertEqual("dom_xss", rows[0][1]["finding_id"])


class HealthProbeTest(_ServerMixin, unittest.TestCase):
    """/api/health must not publish the pairing token unless demo mode is on."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import server
        cls.api = server.make_server(host="127.0.0.1", port=0)
        cls.port_api = cls.api.server_address[1]
        threading.Thread(target=cls.api.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.api.shutdown()
        cls.api.server_close()
        super().tearDownClass()

    def _health(self):
        import json as _json
        import urllib.request
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port_api}/api/health", timeout=10) as resp:
            return _json.loads(resp.read())

    def test_default_health_does_not_leak_the_token(self):
        import os
        os.environ.pop("SCRIPTSENTRY_DEMO", None)
        payload = self._health()
        self.assertNotIn("demo_token", payload)
        self.assertTrue(payload["ok"])

    def test_demo_mode_advertises_the_token_the_console_can_pair_with(self):
        import os
        os.environ["SCRIPTSENTRY_DEMO"] = "1"
        try:
            from api.settings import API_TOKEN
            payload = self._health()
            self.assertEqual(API_TOKEN, payload.get("demo_token"))
            self.assertTrue(payload.get("demo"))
        finally:
            os.environ.pop("SCRIPTSENTRY_DEMO", None)


class OriginTrustTest(unittest.TestCase):
    """Same-origin works wherever the engine is served; the default stays tight.

    A preview URL or container host serves the console from an origin
    (``https://xyz.e2b.app``) that is neither loopback nor GitHub Pages. The
    page's API calls are same-origin, so the engine must accept them — but
    only because the operator chose a non-loopback bind, never by default.
    """

    def setUp(self):
        import api.auth as auth
        self.auth = auth
        self._saved = {k: os.environ.get(k) for k in
                       ("SCRIPTSENTRY_HOST", "SCRIPTSENTRY_ALLOWED_ORIGINS")}
        os.environ.pop("SCRIPTSENTRY_ALLOWED_ORIGINS", None)

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_loopback_origin_is_trusted_by_default(self):
        os.environ["SCRIPTSENTRY_HOST"] = "127.0.0.1"
        self.assertTrue(self.auth.is_allowed_origin("http://127.0.0.1:8000"))
        self.assertTrue(self.auth.is_allowed_origin("http://localhost:8000"))

    def test_unknown_origin_is_rejected_on_loopback_binding(self):
        os.environ["SCRIPTSENTRY_HOST"] = "127.0.0.1"
        self.assertFalse(self.auth.is_allowed_origin("https://evil.example"))

    def test_same_host_is_trusted_when_bound_to_a_concrete_host(self):
        os.environ["SCRIPTSENTRY_HOST"] = "vapt.lab.internal"
        self.assertTrue(self.auth.is_allowed_origin("https://vapt.lab.internal"))
        self.assertTrue(self.auth.is_allowed_origin("http://vapt.lab.internal:8000"))
        self.assertFalse(self.auth.is_allowed_origin("https://evil.example"))

    def test_bind_any_marker_does_not_become_a_wildcard(self):
        # 0.0.0.0 means "every interface", not a hostname: it must not trust
        # an origin claiming that name, and it must not trust arbitrary ones.
        os.environ["SCRIPTSENTRY_HOST"] = "0.0.0.0"
        self.assertFalse(self.auth.is_allowed_origin("https://preview.example"))
        self.assertFalse(self.auth.is_allowed_origin("https://0.0.0.0"))
        self.assertTrue(self.auth.is_allowed_origin("http://127.0.0.1:8000"))

    def test_operator_origin_allowlist_still_applies(self):
        os.environ["SCRIPTSENTRY_HOST"] = "127.0.0.1"
        os.environ["SCRIPTSENTRY_ALLOWED_ORIGINS"] = "https://vapt.lab.internal"
        self.assertTrue(self.auth.is_allowed_origin("https://vapt.lab.internal"))
        self.assertFalse(self.auth.is_allowed_origin("https://other.example"))


class TlsSeverityAccuracyTest(unittest.TestCase):
    """Severity must describe the target, never the operator's mistake.

    Scanning an HTTP port with an https:// URL produced a HIGH `tls_failure`
    citing CWE-295 (improper certificate validation). Nothing about the target
    is wrong -- the URL scheme is. That is the kind of false positive that
    discredits a report on first read.
    """

    def _recon(self, tls_state):
        from core import recon
        from unittest import mock
        with mock.patch.object(recon, "dns_recon", return_value={"host": "e.com", "ips": ["93.184.216.34"]}), \
                mock.patch.object(recon, "http_fingerprint", return_value={"status": 200}), \
                mock.patch.object(recon, "tls_inspection", return_value=tls_state), \
                mock.patch.object(recon, "port_scan", return_value={"open": []}):
            return recon.run_recon("https://e.com", profile="fast")[1]

    def test_a_non_tls_port_is_not_a_high_tls_failure(self):
        findings = self._recon({"tls": None,
                                "error": "[SSL: WRONG_VERSION_NUMBER] wrong version number"})
        by_id = {f["id"]: f for f in findings}
        self.assertNotIn("tls_failure", by_id,
                         "a wrong scheme must not be reported as a TLS vulnerability")
        self.assertIn("tls_not_offered", by_id)
        self.assertEqual("INFO", by_id["tls_not_offered"]["severity"])
        self.assertEqual("", by_id["tls_not_offered"]["cwe"],
                         "CWE-295 does not apply to a port that speaks plain HTTP")

    def test_a_genuine_handshake_problem_stays_high(self):
        findings = self._recon({"tls": None, "error": "certificate verify failed: expired"})
        by_id = {f["id"]: f for f in findings}
        self.assertIn("tls_failure", by_id)
        self.assertEqual("HIGH", by_id["tls_failure"]["severity"])


class VaptCliProfileTest(unittest.TestCase):
    """--vapt must reject a JS-analyzer profile instead of silently degrading.

    `--profile` is shared with the JS analyzer, which also has "strict".
    run_vapt falls back to balanced pacing and a 20-port scan for anything it
    does not recognise, so `--vapt --profile strict` produced a "stricter"
    scan that was weaker than balanced -- with no warning. The API has always
    rejected it (fast|balanced|thorough); the CLI did not.
    """

    def test_strict_is_rejected_for_vapt(self):
        import subprocess
        result = subprocess.run(
            [sys.executable, "main.py", "--vapt", "https://example.com",
             "--profile", "strict"],
            capture_output=True, text=True, timeout=120,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertEqual(2, result.returncode, "bad input must exit 2")
        self.assertIn("JS-analyzer profile", result.stderr)

    def test_the_vapt_profiles_are_accepted(self):
        from config import VAPT_PROFILES
        self.assertEqual(("fast", "balanced", "thorough"), VAPT_PROFILES)


class VaptEvidenceApiTest(unittest.TestCase):
    """The API archives evidence only when asked, and never fails the scan."""

    def test_evidence_is_off_by_default(self):
        """A normal scan must not litter the state directory."""
        from core import vapt_evidence
        import inspect
        src = inspect.getsource(__import__("api.vapt_routes", fromlist=["x"]).VaptRoutesMixin)
        self.assertIn('body.get("evidence", False)', src,
                      "the default must be False, not opt-out")

    def test_evidence_flag_reaches_the_job(self):
        """Parsed value is stored on the job, the same way rps and scan_type are."""
        import inspect
        from api import vapt_routes
        src = inspect.getsource(vapt_routes.VaptRoutesMixin)
        self.assertIn("job.evidence = evidence", src)


class VaptTriageTest(unittest.TestCase):
    """VAPT findings carry a triage state, and it survives a re-scan.

    The HTML report has always said "findings are triage signals -- verify
    before acting", but a VAPT finding had no triage field at all: there was
    nowhere to record *which* signal had been verified. The JS analyzer had the
    whole mechanism (core.triage, persisted in the history DB); VAPT ignored it.
    """

    def setUp(self):
        import tempfile
        from unittest import mock
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.dict(os.environ, {"SCRIPTSENTRY_STATE_DIR": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        # history caches its connection; reset so the temp dir is honoured.
        try:
            import core.history as history
            history.reset_connection()
        except Exception:
            pass

    def _report(self, *findings):
        from core.vapt_report import build_consolidated
        return build_consolidated("https://example.com", "full", "balanced",
                                  vuln=({}, list(findings)))

    def _finding(self, fid="missing_csp", confidence="high"):
        return {"id": fid, "title": f"T {fid}", "severity": "HIGH",
                "confidence": confidence, "evidence": "absent", "phase": "vuln"}

    def test_every_finding_carries_a_triage_state(self):
        report = self._report(self._finding(), self._finding("x_frame", "medium"))
        for f in report["findings"]:
            self.assertIn("triage_status", f)
            self.assertIn("triage_fp", f)
            self.assertTrue(f["triage_fp"])

    def test_initial_state_follows_confidence(self):
        report = self._report(self._finding(confidence="high"),
                              self._finding("med", confidence="medium"))
        by_id = {f["id"]: f["triage_status"] for f in report["findings"]}
        self.assertEqual("open", by_id["missing_csp"])
        self.assertEqual("needs_review", by_id["med"])

    def test_a_stored_decision_overrides_the_default(self):
        """The decision must follow the finding, not the scan."""
        from core import triage as triage_store
        from core.vapt_report import annotate_triage
        first = self._report(self._finding())["findings"][0]
        triage_store.set_triage(first["triage_fp"], "false_positive",
                                "CSP set at the CDN edge")
        again = annotate_triage([dict(first)])
        self.assertEqual("false_positive", again[0]["triage_status"])
        self.assertEqual("CSP set at the CDN edge", again[0]["triage_note"])

    def test_fingerprint_matches_the_history_row(self):
        """A decision addressed by the report must be findable in history.

        history stored the phase in ``file`` to reuse the shared fingerprint,
        so the row hash and the report hash disagreed and every decision was
        orphaned before it was ever made.
        """
        from core.history import _finding_rows, fingerprint
        finding = self._finding()
        report = self._report(finding)
        recorded_fp = _finding_rows(report)[0][0]
        self.assertEqual(recorded_fp, report["findings"][0]["triage_fp"])
        self.assertEqual(fingerprint(finding), recorded_fp)

    def test_js_analyzer_fingerprints_are_unchanged(self):
        """VAPT identity is a new shape; the old one must stay byte-identical.

        Baselines and any stored triage decision key off the JS hash, so a
        change here would silently invalidate committed artifacts. The pinned
        value below was captured from the implementation *before* VAPT triage
        existed.
        """
        from core.history import fingerprint
        js = {"id": "dom_xss", "file": "app.js", "title": "DOM XSS",
              "sink": "innerHTML"}
        self.assertEqual("848d9c8da09f6162fe401eaf2b916404d489505d",
                         fingerprint(js))

    def test_renderers_surface_triage(self):
        from core.vapt_report import render_csv, render_html, render_txt
        report = self._report(self._finding())
        self.assertIn("triage", render_txt(report).lower())
        self.assertIn("Triage", render_html(report))
        self.assertIn("triage_status", render_csv(report))


class ReportRenderTest(unittest.TestCase):
    """Every export format must render the same report without raising."""

    REPORT = {
        "target": "https://example.com",
        "scan_type": "full",
        "profile": "balanced",
        "generated_at": "2026-01-01T00:00:00+00:00",
        "risk_score": 62,
        "verdict": "HIGH",
        "risk": {"score": 62, "verdict": "HIGH", "breakdown": ["2 high findings (+30)"]},
        "counts": {"critical": 0, "high": 2, "medium": 1, "low": 0, "info": 0},
        "executive_summary": "Two high findings need attention.",
        "findings": [{
            "id": "missing_csp", "title": "No Content-Security-Policy",
            "severity": "HIGH", "confidence": "high",
            "evidence": "header absent", "remediation": "Add a CSP.",
            "cwe": "CWE-693", "owasp": "A05:2021", "phase": "vuln",
        }],
        "recon": {"host": "example.com"},
        "vuln": {"checks": {}},
        "fuzz": {"directories": []},
    }

    def test_all_formats_render(self):
        txt = vapt_report.render_txt(self.REPORT)
        self.assertIn("example.com", txt)
        self.assertIn("missing_csp", txt)

        html = vapt_report.render_html(self.REPORT)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("Content-Security-Policy", html)

        csv = vapt_report.render_csv(self.REPORT)
        self.assertIn("missing_csp", csv)

        payload = json.loads(vapt_report.render_json(self.REPORT))
        self.assertEqual(payload["risk_score"], 62)

    def test_csv_escapes_formula_injection(self):
        report = dict(self.REPORT)
        report["findings"] = [dict(self.REPORT["findings"][0],
                                   title="=HYPERLINK(\"http://evil\")")]
        csv = vapt_report.render_csv(report)
        self.assertNotIn(",=HYPERLINK", csv)

    def test_html_escapes_title_markup(self):
        report = dict(self.REPORT)
        report["findings"] = [dict(self.REPORT["findings"][0],
                                   title="<script>alert(1)</script>")]
        html = vapt_report.render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html)


class VaptApiTest(_ServerMixin, unittest.TestCase):
    """The HTTP contract the VAPT console polls."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import server
        from api.settings import WEB_ROOT
        cls.WEB_ROOT = WEB_ROOT
        cls.api = server.make_server(host="127.0.0.1", port=0)
        cls.api_port = cls.api.server_address[1]
        cls.api_thread = threading.Thread(target=cls.api.serve_forever, daemon=True)
        cls.api_thread.start()
        cls.token = server.API_TOKEN

    @classmethod
    def tearDownClass(cls):
        cls.api.shutdown()
        cls.api.server_close()
        super().tearDownClass()

    def _request(self, path, *, method="GET", body=None, token=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=60)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-ScriptSentry-Token"] = token
        payload = json.dumps(body) if body is not None else None
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def test_static_pages_are_served(self):
        for path in ("/vapt/", "/help/", "/tool/", "/vapt/app.js", "/vapt/vapt.css"):
            status, _ = self._request(path)
            self.assertEqual(status, 200, f"{path} should be served")

    def test_root_redirects_to_the_vapt_console(self):
        # A real 302 (not a silent rewrite): the browser's base URL must become
        # /vapt/ so the console's assets resolve against that directory.
        status, _ = self._request("/")
        self.assertEqual(status, 302)
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=30)
        conn.request("GET", "/")
        response = conn.getresponse()
        self.assertEqual("/vapt/", response.getheader("Location"))
        response.read()
        conn.close()

        status, data = self._request("/vapt/")
        self.assertEqual(status, 200)
        self.assertIn(b"VAPT", data)

    def test_scan_requires_pairing_token(self):
        status, _ = self._request("/api/vapt/scan", method="POST",
                                  body={"target": self.target})
        self.assertEqual(status, 401)

    def test_scan_rejects_bad_input(self):
        cases = [
            {"target": ""},
            {"target": self.target, "scan_type": "nope"},
            {"target": self.target, "profile": "nope"},
            {"target": self.target, "modules": "recon"},
            {"target": self.target, "engines": "nmap"},
            {"target": self.target, "engines": ["--script=all"]},
            {"target": self.target, "engines": []},
            {"target": self.target, "rps": float("nan")},
            {"target": self.target, "auth": {"headers": {"Host": "not-allowed"}}},
            {"target": self.target, "scan_type": "full", "auth": {
                "headers": {"Authorization": "Bearer fixture-only-token"},
                "verify_path": "/me", "marker": "fixture-user"}},
        ]
        for body in cases:
            status, data = self._request("/api/vapt/scan", method="POST",
                                         body=body, token=self.token)
            self.assertEqual(status, 400, f"{body} should be a 400, got {status}")
            self.assertFalse(json.loads(data)["ok"])

    def test_engine_health_requires_auth_and_reports_availability(self):
        status, _ = self._request("/api/vapt/engines")
        self.assertEqual(status, 401)
        status, data = self._request("/api/vapt/engines", token=self.token)
        self.assertEqual(status, 200)
        engines = json.loads(data)["engines"]
        self.assertTrue(engines["native"]["available"])
        self.assertIn("available", engines["nmap"])
        self.assertIn("available", engines["nuclei"])

    def test_full_scan_roundtrip(self):
        import time
        status, data = self._request(
            "/api/vapt/scan", method="POST", token=self.token,
            body={"target": self.target, "scan_type": "vuln", "profile": "fast"})
        self.assertEqual(status, 200)
        job_id = json.loads(data)["job_id"]
        self.assertTrue(job_id)

        deadline = time.time() + 90
        job = {}
        while time.time() < deadline:
            status, data = self._request(
                f"/api/vapt/status?job_id={job_id}", token=self.token)
            self.assertEqual(status, 200)
            job = json.loads(data)["job"]
            if job["status"] in ("done", "error", "canceled"):
                break
            time.sleep(0.2)
        self.assertEqual(job["status"], "done", f"scan did not finish: {job}")
        self.assertEqual(job["percent"], 100)

        status, data = self._request(
            f"/api/vapt/result?job_id={job_id}", token=self.token)
        self.assertEqual(status, 200)
        payload = json.loads(data)
        self.assertTrue(payload["ready"])
        report = payload["payload"]["vapt"]
        self.assertEqual(report["scan_type"], "vuln")
        self.assertIn("risk_score", report)

        # Export from the finished payload.
        status, data = self._request(
            "/api/vapt/report?format=json", method="POST", token=self.token,
            body={"payload": payload["payload"]})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["target"], self.target)

    def test_read_endpoints_require_the_token(self):
        """Poll results must not be readable without the pairing token.

        The scan POST was gated but the two GETs were not, so anyone who could
        reach the port could pull a finished report -- targets, open ports,
        exposed files -- straight out of the engine. Every other test in this
        class sends a token, which is exactly why the hole survived.
        """
        for path in ("/api/vapt/status?job_id=deadbeef",
                     "/api/vapt/result?job_id=deadbeef",
                     "/api/vapt/status"):
            status, data = self._request(path)  # no token at all
            self.assertEqual(401, status, f"{path} leaked without a token")
            self.assertIn("token", json.loads(data)["error"].lower())

            # A wrong token must be refused exactly like a missing one.
            status, _ = self._request(path, token="not-the-real-token")
            self.assertEqual(401, status, f"{path} accepted a bad token")

    def test_unknown_job_is_404(self):
        for path in ("/api/vapt/status?job_id=deadbeef",
                     "/api/vapt/result?job_id=deadbeef"):
            status, _ = self._request(path, token=self.token)
            self.assertEqual(status, 404, f"{path} should 404")

    def test_bad_export_format_is_400(self):
        status, _ = self._request("/api/vapt/report?format=pdf", method="POST",
                                  token=self.token, body={"payload": {"target": "x"}})
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()


class ReconCoverageTest(unittest.TestCase):
    """A profile name must mean something measurable.

    Two silent degradations lived here. ``thorough`` sliced a 26-entry port
    list with a limit of 50, so the "most complete" profile was identical to
    ``balanced`` and port 27017 was unreachable at *every* profile. And the
    default profile's first 20 ports were the IANA numbers in list order, so
    8080/8443/8000 -- the ports a web assessment is actually looking for --
    were never probed unless the operator chose thorough. A scan can look
    straight at a site on :8080 and report nothing while honestly claiming it
    checked the host.
    """

    def test_every_profile_covers_the_web_ports(self):
        from core import recon
        web_ports = {80, 443, 8080, 8000, 8443}
        for profile, count in recon.PORT_PROFILE_COUNT.items():
            with self.subTest(profile=profile):
                probed = set(recon.COMMON_PORTS[:count])
                self.assertTrue(web_ports <= probed,
                                f"{profile} cannot see {sorted(web_ports - probed)}")

    def test_thorough_is_a_strict_superset_of_balanced(self):
        from core import recon
        fast = set(recon.COMMON_PORTS[:recon.PORT_PROFILE_COUNT["fast"]])
        balanced = set(recon.COMMON_PORTS[:recon.PORT_PROFILE_COUNT["balanced"]])
        thorough = set(recon.COMMON_PORTS[:recon.PORT_PROFILE_COUNT["thorough"]])
        self.assertLess(fast, balanced, "fast is not a subset of balanced")
        self.assertLess(balanced, thorough, "thorough must probe more than balanced")

    def test_no_profile_claims_more_ports_than_exist(self):
        from core import recon
        for profile, count in recon.PORT_PROFILE_COUNT.items():
            self.assertLessEqual(count, len(recon.COMMON_PORTS),
                                 f"{profile} asks for {count} of {len(recon.COMMON_PORTS)}")

    def test_every_scanned_port_has_a_service_name(self):
        """'unknown' in a report means the operator learns nothing."""
        from core import recon
        unmapped = [p for p in recon.COMMON_PORTS if p not in recon.PORT_SERVICES]
        self.assertEqual([], unmapped, f"ports with no service label: {unmapped}")


class DnsReconTest(unittest.TestCase):
    """DNS recon must report what the resolver said, not a guess.

    The original implementation hardcoded ``records["MX"] = []`` (and TXT, NS,
    CNAME) while carrying a comment saying the lookups needed a library. The
    output was indistinguishable from a genuine negative answer, so a report
    read "MX: none" for domains with working mail. That is worse than not
    supporting the record at all.
    """

    def test_real_mx_records_are_returned(self):
        from core import recon
        result = recon.dns_recon("gmail.com")
        self.assertTrue(result["records"]["MX"],
                        "a mail-serving domain reported no MX records")
        self.assertTrue(any("gmail" in mx for mx in result["records"]["MX"]))

    def test_real_ns_and_txt_records_are_returned(self):
        from core import recon
        result = recon.dns_recon("example.com")
        self.assertTrue(result["records"]["NS"], "no NS records resolved")
        self.assertTrue(result["records"]["TXT"], "no TXT records resolved")

    def test_a_or_aaaa_addresses_are_correctly_separated(self):
        from core import recon
        result = recon.dns_recon("example.com")
        for address in result["records"]["A"]:
            self.assertNotIn(":", address, "an IPv6 address was filed under A")
        for address in result["records"]["AAAA"]:
            self.assertIn(":", address, "an IPv4 address was filed under AAAA")

    def test_a_failed_lookup_is_not_reported_as_an_empty_answer(self):
        """'could not ask' and 'there are none' must be distinguishable."""
        from unittest import mock
        from core import recon
        result = recon.dns_recon("example.com")
        with mock.patch.object(recon, "_dns_query", side_effect=OSError("no route")):
            failed = recon.dns_recon("example.com")
        self.assertTrue(failed["unavailable"], "a failed lookup was silently empty")
        for record_type in failed["unavailable"]:
            self.assertEqual([], failed["records"][record_type])
        # ...while a domain that really has no such record is not marked failed.
        self.assertNotIn("TXT", result["unavailable"])


class FuzzProfileTest(unittest.TestCase):
    """Profile depth must be real, and a longer list must never find less.

    ``thorough`` used to be built on the same wordlist as ``balanced`` while
    carrying a larger request cap, so it could not discover anything the cheap
    profile could not. Worse, the cap truncated the *list* rather than bounding
    the work: a longer wordlist shared one budget, so "thorough" covered fewer
    words than "balanced" and could miss paths the weakest profile found.
    """

    def test_the_wordlists_are_order_preserving_unique(self):
        from core import fuzzer
        for name in ("DIR_WORDLIST_SMALL", "DIR_WORDLIST_MEDIUM", "DIR_WORDLIST_LARGE"):
            words = getattr(fuzzer, name)
            self.assertEqual(len(words), len(set(words)),
                             f"{name} has duplicate paths (wasted requests)")

    def test_thorough_discovers_more_than_balanced(self):
        from core import fuzzer
        self.assertGreater(len(set(fuzzer.DIR_WORDLIST_LARGE)),
                           len(set(fuzzer.DIR_WORDLIST_MEDIUM)))

    def test_a_cap_bounds_work_without_silently_reordering_coverage(self):
        from core import fuzzer
        words = fuzzer.DIR_WORDLIST_LARGE
        capped = fuzzer.cap_moves_work_not_results(words, 25)
        self.assertEqual(words[:25], capped,
                         "capping must keep a deterministic, explainable prefix")
        self.assertEqual(words, fuzzer.cap_moves_work_not_results(words, len(words)))

    def test_tiers_are_nested_supersets(self):
        from core import fuzzer
        small = set(fuzzer.DIR_WORDLIST_SMALL)
        medium = set(fuzzer.DIR_WORDLIST_MEDIUM)
        large = set(fuzzer.DIR_WORDLIST_LARGE)
        self.assertTrue(small <= medium <= large,
                        "a lower tier has a path the higher tier lacks")

    def test_request_caps_exist_for_every_profile(self):
        from core import fuzzer
        for profile in ("fast", "balanced", "thorough"):
            self.assertIn(profile, fuzzer.DIR_WORDLIST_CAPS)


class DirectoryListingTest(unittest.TestCase):
    """Autoindex pages are a real finding, and the check was never written.

    The build plan advertised "directory listing" detection; no code
    implemented it, so an exposed index was reported at most as "directory
    found" with no statement that its contents were enumerable.
    """

    def test_apache_and_nginx_autoindex_pages_are_recognised(self):
        from core.fuzzer import looks_like_directory_listing
        cases = [
            "<html><head><title>Index of /backup</title></head><body></body></html>",
            "<html><head><title>Index of /log/</title></head>"
            "<body><pre><a href=\"../\">../</a></pre></body></html>",
            "<html><head><title>index of /private/</title></head></html>",
        ]
        for body in cases:
            with self.subTest(body=body[:40]):
                self.assertTrue(looks_like_directory_listing(body))

    def test_prose_and_normal_pages_do_not_match(self):
        from core.fuzzer import looks_like_directory_listing
        for body in ("<p>This is an index of / articles about testing.</p>",
                     "<html><body><h1>Welcome</h1></body></html>",
                     ""):
            with self.subTest(body=body[:40]):
                self.assertFalse(looks_like_directory_listing(body))

    def test_the_finding_carries_real_evidence_and_a_cwe(self):
        from core import fuzzer
        server = ThreadingHTTPServer(("127.0.0.1", 0), _AutoindexHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with mock.patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            _hits, findings = fuzzer.fuzz_directories(
                f"http://127.0.0.1:{server.server_address[1]}/",
                wordlist=["backup"], max_requests=5)
        listing = [f for f in findings if f["id"] == "dir_listing"]
        self.assertEqual(1, len(listing), f"findings were {findings}")
        self.assertEqual("CWE-548", listing[0]["cwe"])
        self.assertIn("/backup", listing[0]["evidence"])


class DocumentedNumbersTest(unittest.TestCase):
    """Numbers written in prose must match the numbers in code.

    The operator docs state the port budget per profile. When the list changed
    from 10/20/50 to 7/14/27 the prose was one edit away from lying, and a
    reader has no way to check. This test is that check.
    """

    def _docs(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "docs", "VAPT.md")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_the_documented_port_budget_matches_the_code(self):
        from core import recon
        docs = self._docs()
        counts = recon.PORT_PROFILE_COUNT
        expected = f"{counts['fast']} ports, `balanced` {counts['balanced']}, `thorough` {counts['thorough']}"
        self.assertIn(expected, docs,
                      "docs/VAPT.md no longer states the real per-profile port budget")

    def test_the_documented_accuracy_count_matches_the_planted_set(self):
        import tests.test_vapt_accuracy as accuracy
        docs = self._docs()
        planted = len(accuracy.PLANTED) + len(accuracy.PLANTED_DIR)
        self.assertIn(f"| {planted} | **{planted}/{planted} found", docs,
                      "the measured-accuracy table disagrees with the planted flaw set")
