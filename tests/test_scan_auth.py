"""Authenticated scanning against controlled loopback services only.

No test credentials are real. No login automation or external target traffic.
"""
import copy
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from core.scan_auth import (ScanAuth, credential_scope, current_auth, load_auth_file,
                            prepare_auth, request_headers)
from core.vapt_service import run_vapt

TOKEN = "fixture-bearer-token-192837"
COOKIE_VALUE = "fixture-session-817263"
CONFIG = {"headers": {"Authorization": "Bearer " + TOKEN},
          "verify_path": "/private/me", "marker": "authenticated-fixture-user"}


class ConfigTests(unittest.TestCase):
    def test_accepted_headers_and_repr_does_not_disclose(self):
        auth = prepare_auth("https://example.com/", CONFIG, modules=["vuln"])
        self.assertIsInstance(auth, ScanAuth)
        self.assertNotIn(TOKEN, repr(auth))
        self.assertEqual(dict(auth.headers), CONFIG["headers"])
        self.assertIsNone(prepare_auth("https://example.com/", None))

    def test_invalid_configuration_fails_without_echoing_values(self):
        cases = [[], "text", {}, {**CONFIG, "arbitrary": TOKEN},
                 {**CONFIG, "headers": {"Host": TOKEN}},
                 {**CONFIG, "headers": {"Authorization": "Basic " + TOKEN}},
                 {**CONFIG, "headers": {"Cookie": "bad cookie"}},
                 {**CONFIG, "headers": {"Cookie": "session=" + TOKEN + "\r\nHost: evil"}},
                 {**CONFIG, "verify_path": "//evil.example/me"},
                 {**CONFIG, "verify_path": "/a\\evil"},
                 {**CONFIG, "verify_path": "/private#fragment"},
                 {**CONFIG, "marker": ""}, {**CONFIG, "expected_status": 302},
                 {**CONFIG, "expected_status": True}]
        for case in cases:
            with self.subTest(case=str(case)[:35]), self.assertRaises(ValueError) as raised:
                prepare_auth("https://example.com", case)
            self.assertNotIn(TOKEN, str(raised.exception))

    def test_plaintext_public_and_private_hosts_rejected(self):
        with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            for target in ("http://example.com", "http://10.0.0.1", "http://169.254.169.254"):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    prepare_auth(target, CONFIG)
            self.assertIsNotNone(prepare_auth("http://127.0.0.1:8080", CONFIG))

    def test_unsupported_js_and_nuclei_rejected_before_probing(self):
        for options in ({"engines": ["native", "nuclei"]}, {"modules": ["js"]}):
            with self.assertRaises(ValueError):
                prepare_auth("https://example.com", CONFIG, **options)
        with patch("core.scan_auth.ScanAuth.verify") as verify, self.assertRaises(ValueError):
            run_vapt("https://example.com", auth=CONFIG)  # default full includes JS
        verify.assert_not_called()

    def test_credentials_not_permitted_in_target_or_verification_url(self):
        for target, config in [
            ("https://example.com/?token=" + TOKEN, CONFIG),
            ("https://example.com/", {**CONFIG, "verify_path": "/me?token=" + TOKEN})]:
            with self.assertRaises(ValueError):
                prepare_auth(target, config)

    def test_scope_blocks_port_scheme_host_changes(self):
        auth = prepare_auth("https://example.com", CONFIG)
        with credential_scope(auth):
            self.assertEqual(request_headers("https://EXAMPLE.com:443/a")["Authorization"], "Bearer " + TOKEN)
            for target in ("http://example.com/a", "https://example.com:8443/a", "https://other.example/a"):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    request_headers(target)
        self.assertIsNone(current_auth())

    def test_contexts_isolated_across_threads_and_reset_after_error(self):
        auth = prepare_auth("https://example.com", CONFIG)
        seen = []
        with credential_scope(auth):
            thread = threading.Thread(target=lambda: seen.append(current_auth()))
            thread.start()
            thread.join()
            self.assertEqual(seen, [None])
            with self.assertRaises(RuntimeError), credential_scope(None):
                self.assertIsNone(current_auth())
                raise RuntimeError("fixture")
            self.assertIsNotNone(current_auth())
        self.assertIsNone(current_auth())

    def test_owner_only_file_and_malformed_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "credentials.json")
            path.write_text(json.dumps(CONFIG))
            path.chmod(0o600)
            self.assertEqual(load_auth_file(path), CONFIG)
            if os.name == "posix":
                path.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "owner-only"):
                    load_auth_file(path)
            path.chmod(0o600)
            path.write_text("bad-json-" + TOKEN)
            with self.assertRaises(ValueError) as raised:
                load_auth_file(path)
            self.assertNotIn(TOKEN, str(raised.exception))

    def test_redacts_echoes_encoded_values_and_response_cookie_fields(self):
        from urllib.parse import quote
        config = {**CONFIG, "headers": {**CONFIG["headers"], "Cookie": "session=" + COOKIE_VALUE}}
        auth = prepare_auth("https://example.com", config)
        raw = {"headers": {"Set-Cookie": "new-session=server-generated-secret"},
               "cookies": ["new-session=server-generated-secret"],
               "body": TOKEN + " " + COOKIE_VALUE + " " + quote("Bearer " + TOKEN),
               "diagnostic": "Cookie: secret-whole-line\nrest", TOKEN: TOKEN}
        scrubbed = json.dumps(auth.scrub(raw))
        for secret in (TOKEN, COOKIE_VALUE, "server-generated-secret", "secret-whole-line"):
            self.assertNotIn(secret, scrubbed)


class AuthFixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        owner = self.server
        authenticated = (self.headers.get("Authorization") == "Bearer " + TOKEN
                         or self.headers.get("Cookie") == "session=" + COOKIE_VALUE)
        with owner.lock:
            owner.seen.append((self.path, authenticated, dict(self.headers)))
            if self.path.startswith("/private/me") and authenticated:
                owner.verifications += 1
            expired = owner.expire and owner.verifications > 1
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", owner.redirect_to)
            self.end_headers()
            return
        if self.path == "/public-me":
            body, status = b"authenticated-fixture-user", 200
        elif self.path == "/private/me":
            body = b"authenticated-fixture-user" if authenticated and not expired else b"login required"
            status = 200 if authenticated and not expired else 401
        elif self.path == "/.env" and authenticated:
            body, status = ("DATABASE_PASSWORD=" + TOKEN).encode(), 200
        elif self.path == "/admin" and authenticated:
            body, status = b"protected administrator dashboard fixture", 200
        else:
            body, status = b"not found", 404
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Set-Cookie", "session=server-generated-secret")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        self.server.method_probes.append(self.command)
        self.send_response(204)
        self.end_headers()

    do_PUT = do_TRACE = do_DELETE

    def log_message(self, *args):
        pass


class NativeAuthIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), AuthFixture)
        self.server.seen = []
        self.server.method_probes = []
        self.server.verifications = 0
        self.server.expire = False
        self.server.redirect_to = "http://127.0.0.1:1/private"
        self.server.lock = threading.Lock()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.env = patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.target = f"http://127.0.0.1:{self.server.server_port}"

    def scan(self, config=CONFIG):
        # Recon DNS/socket work isn't relevant to this HTTP auth fixture and
        # must not cause public resolver traffic from a controlled test.
        with patch("core.vapt_service.recon.run_recon", return_value=({}, [])):
            return run_vapt(self.target, scan_type="vuln", profile="fast", auth=config)

    def test_one_protected_flaw_detected_with_bearer_no_secret_in_report_or_archive(self):
        from core.vapt_report import render_csv, render_html, render_json, render_txt
        from core.vapt_evidence import collect, verify
        report = self.scan()
        findings = [f for f in report["findings"] if f["id"] == "sensitive_file"]
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["location"].endswith("/.env"))
        self.assertTrue(report["authentication"]["preflight_verified"])
        self.assertTrue(report["authentication"]["end_verified"])
        self.assertEqual(self.server.method_probes, [])
        self.assertIn("skipped", report["vuln"]["checks"]["methods"])
        self.assertTrue(any(path == "/.env" and authenticated for path, authenticated, _ in self.server.seen))
        for render in (render_csv, render_html, render_json, render_txt):
            text = render(report)
            self.assertNotIn(TOKEN, text)
            self.assertNotIn("server-generated-secret", text)
        with tempfile.TemporaryDirectory() as directory:
            collect(report, directory)
            self.assertTrue(verify(directory)["ok"])
            for path in Path(directory).glob("*.json"):
                self.assertNotIn(TOKEN, path.read_text())
                self.assertNotIn("server-generated-secret", path.read_text())
        self.assertIsNone(current_auth())

    def test_cookie_mode_hits_same_planted_flaw(self):
        config = {**CONFIG, "headers": {"Cookie": "session=" + COOKIE_VALUE}}
        report = self.scan(config)
        self.assertEqual(sum(f["id"] == "sensitive_file" for f in report["findings"]), 1)
        self.assertTrue(report["authentication"]["end_verified"])
        self.assertNotIn(COOKIE_VALUE, json.dumps(report))

    def test_native_fuzz_discovery_receives_scoped_credentials(self):
        with patch("core.fuzzer.DIR_WORDLIST_SMALL", ["admin"]):
            report = run_vapt(self.target, scan_type="fuzz", modules=["fuzz"],
                              profile="fast", auth=CONFIG)
        self.assertTrue(report["authentication"]["end_verified"])
        self.assertTrue(any(path == "/admin" and authenticated for path, authenticated, _ in self.server.seen))
        self.assertTrue(any(f["id"] == "fuzz_dir" for f in report["findings"]))
        self.assertNotIn(TOKEN, json.dumps(report))

    def test_anonymous_scan_cannot_see_protected_fixture(self):
        report = self.scan(None)
        self.assertFalse(any(f["id"] == "sensitive_file" for f in report["findings"]))
        self.assertNotIn("authentication", report)

    def test_wrong_token_fails_before_assessment_probes(self):
        wrong = {**CONFIG, "headers": {"Authorization": "Bearer incorrect-fixture-token"}}
        with self.assertRaisesRegex(ValueError, "Auth verification failed"):
            self.scan(wrong)
        self.assertEqual({path for path, _, _ in self.server.seen}, {"/private/me"})
        self.assertIsNone(current_auth())

    def test_public_marker_does_not_count_as_authentication(self):
        with self.assertRaisesRegex(ValueError, "passes anonymously"):
            self.scan({**CONFIG, "verify_path": "/public-me"})
        self.assertFalse(any(authenticated for _, authenticated, _ in self.server.seen))

    def test_expired_session_end_check_marks_partial_not_clean(self):
        self.server.expire = True
        report = self.scan()
        self.assertFalse(report["authentication"]["end_verified"])
        self.assertEqual(report["engines"]["native"]["status"], "partial")
        self.assertTrue(any("auth verification" in w for w in report["coverage_warnings"]))

    def test_cross_origin_redirect_never_contacts_destination(self):
        from core.url_policy import safe_get
        second = ThreadingHTTPServer(("127.0.0.1", 0), AuthFixture)
        second.seen = []
        second.lock = threading.Lock()
        second.expire = False
        second.verifications = 0
        t = threading.Thread(target=second.serve_forever, daemon=True)
        t.start()
        self.server.redirect_to = f"http://127.0.0.1:{second.server_port}/private/me"
        try:
            auth = prepare_auth(self.target, CONFIG)
            with credential_scope(auth), self.assertRaisesRegex(ValueError, "outside"):
                safe_get(self.target + "/redirect", timeout=2)
            self.assertEqual(second.seen, [])
        finally:
            second.shutdown()
            second.server_close()
            t.join()

    def test_same_origin_redirect_keeps_scoped_credentials(self):
        from core.url_policy import safe_get
        self.server.redirect_to = self.target + "/private/me"
        with credential_scope(prepare_auth(self.target, CONFIG)):
            response = safe_get(self.target + "/redirect", timeout=2)
        self.assertEqual(response.status_code, 200)
        self.assertIn("authenticated-fixture-user", response.text)
        response.close()
        self.assertTrue(all(authenticated for _, authenticated, _ in self.server.seen))

    def test_ambient_netrc_proxies_and_tls_override_are_not_used(self):
        from core.url_policy import safe_get
        session = Mock()
        response = Mock(is_redirect=False, status_code=200)
        session.get.return_value = response
        auth = prepare_auth(self.target, CONFIG)
        with credential_scope(auth), patch("core.url_policy.requests.Session", return_value=session):
            self.assertIs(safe_get(self.target, timeout=1), response)
        self.assertIs(session.trust_env, False)
        for value in (False, 0, None, ""):
            with self.subTest(verify=value), credential_scope(auth), self.assertRaisesRegex(ValueError, "TLS verification"):
                safe_get(self.target, verify=value)

    def test_credentials_do_not_bleed_into_subsequent_anonymous_requests(self):
        from core.url_policy import safe_get
        with credential_scope(prepare_auth(self.target, CONFIG)):
            response = safe_get(self.target + "/private/me", timeout=2)
            response.close()
        response = safe_get(self.target + "/private/me", timeout=2)
        self.assertEqual(response.status_code, 401)
        response.close()

    def test_two_concurrent_scans_do_not_share_credential_headers(self):
        results, errors = [], []
        def run(config):
            try:
                report = run_vapt(self.target, scan_type="vuln", profile="fast", auth=config)
                results.append(report["authentication"]["end_verified"])
            except Exception as exc:
                errors.append(str(exc))
        configs = [CONFIG, {**CONFIG, "headers": {"Cookie": "session=" + COOKIE_VALUE}}]
        with patch("core.vapt_service.recon.run_recon", return_value=({}, [])):
            threads = [threading.Thread(target=run, args=(config,)) for config in configs]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=15)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(results, [True, True])
        for _, _, headers in self.server.seen:
            self.assertFalse("Authorization" in headers and "Cookie" in headers)

    def test_cancel_before_verification_does_not_contact_target(self):
        with self.assertRaisesRegex(RuntimeError, "canceled"):
            run_vapt(self.target, scan_type="vuln", auth=CONFIG, cancel_check=lambda: True)
        self.assertEqual(self.server.seen, [])

    def test_cli_file_configuration_writes_only_scrubbed_reports(self):
        import contextlib
        import io
        from main import main
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory, "fixture-auth.json")
            config_path.write_text(json.dumps(CONFIG))
            config_path.chmod(0o600)
            output = Path(directory, "reports")
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch("core.vapt_service.recon.run_recon", return_value=({}, [])), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(["--vapt", self.target, "--scan-type", "vuln", "--profile", "fast",
                             "--auth-file", str(config_path), "--output", str(output), "--format", "all"])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertNotIn(TOKEN, stdout.getvalue() + stderr.getvalue())
            report_files = list(output.glob("vapt-report.*"))
            self.assertEqual(len(report_files), 4)
            for file in report_files:
                self.assertNotIn(TOKEN, file.read_text())
            report = json.loads((output / "vapt-report.json").read_text())
            self.assertTrue(report["authentication"]["end_verified"])

    def test_paired_api_job_history_and_evidence_do_not_retain_credentials(self):
        import http.client
        import time
        import server
        api = server.make_server(host="127.0.0.1", port=0)
        api_thread = threading.Thread(target=api.serve_forever, daemon=True)
        api_thread.start()
        def request(path, body=None):
            client = http.client.HTTPConnection("127.0.0.1", api.server_port, timeout=5)
            client.request("POST" if body is not None else "GET", path,
                body=json.dumps(body) if body is not None else None,
                headers={"Content-Type": "application/json", "X-ScriptSentry-Token": server.API_TOKEN})
            response = client.getresponse()
            data, status = json.loads(response.read()), response.status
            client.close()
            self.assertNotIn(TOKEN, json.dumps(data))
            self.assertEqual(status, 200, data)
            return data
        try:
            with tempfile.TemporaryDirectory() as state, \
                    patch.dict(os.environ, {"SCRIPTSENTRY_STATE_DIR": state}), \
                    patch("core.history.record_scan") as record:
                started = request("/api/vapt/scan", {"target": self.target, "scan_type": "vuln",
                    "modules": ["vuln"], "profile": "fast", "auth": CONFIG, "evidence": True})
                job_id = started["job_id"]
                deadline = time.monotonic() + 15
                result = {}
                while time.monotonic() < deadline:
                    result = request("/api/vapt/result?job_id=" + job_id)
                    if result.get("ready") or result["job"]["status"] in ("error", "canceled"):
                        break
                    time.sleep(0.05)
                self.assertTrue(result.get("ready"), result)
                self.assertTrue(result["payload"]["vapt"]["authentication"]["end_verified"])
                self.assertNotIn("auth", result["job"])
                record.assert_called_once()
                self.assertNotIn(TOKEN, json.dumps(record.call_args.args[0]))
                files = list(Path(state).rglob("*.json"))
                self.assertTrue(any(p.name == "authentication.json" for p in files))
                for file in files:
                    self.assertNotIn(TOKEN, file.read_text())
        finally:
            api.shutdown()
            api.server_close()
            api_thread.join()

    def test_metadata_stays_blocked_with_supplied_credentials(self):
        with patch("socket.create_connection") as connect, \
                self.assertRaisesRegex(ValueError, "Auth verification failed"):
            run_vapt("https://169.254.169.254", scan_type="vuln", auth=CONFIG)
        connect.assert_not_called()

    def test_echoed_transport_errors_and_progress_are_scrubbed(self):
        messages = []
        def malicious_recon(*args, progress=None, **kwargs):
            progress("recon", "Echo: " + TOKEN, 0.5)
            raise ValueError("transport diagnostic " + TOKEN)
        with patch("core.scan_auth.ScanAuth.verify", side_effect=[False, True]), \
                patch("core.vapt_service.recon.run_recon", side_effect=malicious_recon), \
                self.assertRaises(ValueError) as error:
            run_vapt(self.target, scan_type="recon", auth=CONFIG,
                     progress=lambda phase, message, percent: messages.append(message))
        self.assertNotIn(TOKEN, str(error.exception))
        self.assertNotIn(TOKEN, json.dumps(messages))
        self.assertIsNone(current_auth())


if __name__ == "__main__":
    unittest.main()
