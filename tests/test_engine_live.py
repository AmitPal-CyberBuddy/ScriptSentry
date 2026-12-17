"""Opt-in real-binary smoke tests, ONLY against our own loopback fixtures.

SCRIPTSENTRY_ENGINE_LIVE_TESTS=1 python -m unittest tests.test_engine_live -v
Requires nmap/Nuclei on PATH (or the documented server-side BIN env vars).
No public systems are scanned; this is an adapter contract, not a CVE benchmark.
"""
import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from core.scan_engines import binary_path, run_engine

LIVE = os.environ.get("SCRIPTSENTRY_ENGINE_LIVE_TESTS") == "1"


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        body = b"planted-vulnerability" if self.path == "/vulnerable/planted" else b"hardened-target"
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@unittest.skipUnless(LIVE, "Set SCRIPTSENTRY_ENGINE_LIVE_TESTS=1 for real binaries")
class LiveEngineTests(unittest.TestCase):
    def test_nmap_identifies_controlled_http_service(self):
        if not binary_path("nmap"):
            self.skipTest("nmap is not installed")
        try:
            server = ThreadingHTTPServer(("127.0.0.1", 8080), Fixture)
        except OSError:
            self.skipTest("Fixture port 8080 is in use")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            from core.vapt_service import run_vapt
            from core.vapt_evidence import collect, verify
            # Only external DNS-record discovery is stubbed. Native/nmap socket
            # scans and service probes run against real loopback transports.
            with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}), \
                    patch("core.recon._lookup_records", return_value=([], "")):
                report = run_vapt("http://127.0.0.1:8080", scan_type="recon",
                                  profile="fast", engines=["native", "nmap"])
            detail = report["engines"]["nmap"]
            findings = [f for f in report["findings"] if f["engine"] == "nmap"]
            self.assertEqual(detail["status"], "complete", detail)
            self.assertTrue(any(p["port"] == 8080 and p["service"] == "http"
                                for p in detail["result"]["open"]), detail)
            self.assertTrue(all(f["severity"] == "INFO" for f in findings))
            group = next(g for g in report["related_observations"]
                         if g["location"] == "tcp://127.0.0.1:8080")
            self.assertEqual(group["engines"], ["native", "nmap"])
            with tempfile.TemporaryDirectory() as archive:
                collect(report, archive)
                verified = verify(archive)
                self.assertTrue(verified["ok"], verified)
                self.assertEqual(verified["checked"], 4)

        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_nuclei_one_planted_match_zero_hardened_matches(self):
        if not binary_path("nuclei"):
            self.skipTest("nuclei is not installed")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        template = '''id: scriptsentry-fixture
info:
  name: Controlled adapter fixture (not a real vulnerability)
  author: scriptsentry-tests
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/planted"
    matchers:
      - type: word
        words:
          - "planted-vulnerability"
'''
        try:
            with tempfile.TemporaryDirectory() as library:
                Path(library, "fixture.yaml").write_text(template)
                with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1",
                                             "SCRIPTSENTRY_NUCLEI_TEMPLATES": library}):
                    for route, count in (("vulnerable", 1), ("hardened", 0)):
                        with self.subTest(route=route):
                            target = f"http://127.0.0.1:{server.server_port}/{route}"
                            detail, findings = run_engine("nuclei", target, profile="fast")
                            self.assertEqual(detail["status"], "complete", detail)
                            self.assertEqual(len(findings), count, detail)
                            self.assertEqual(detail["proxy"]["blocked"], 0)
                            self.assertGreater(detail["proxy"]["connections"], 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
