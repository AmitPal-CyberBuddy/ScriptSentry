"""Engine contracts measured without needing system-wide scanner installs."""
import copy
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from core.engine_process import ProcessResult, engine_environment, run_process
from core.engine_scope import ScopeProxy, pin_target
from core.engine_templates import screen_template, stage_templates
from core.scan_engines import (_argv_nmap, _argv_nuclei, engine_health, parse_nmap,
                               parse_nuclei, resolve_engines, run_engine)
from core.url_policy import _validate_and_pin, is_safe_destination

SCOPE = {"url": "http://example.com", "host": "example.com", "port": 80,
         "scheme": "http", "ips": ["93.184.216.34"]}
XML = '''<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun version="7.95">
<host><address addr="93.184.216.34" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="8080"><state state="open"/>
<service name="http" product="Example" version="1.2"><cpe>cpe:/a:example</cpe></service></port>
<port protocol="tcp" portid="22"><state state="closed"/></port>
</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'''
MATCH = {"template-id": "example-cve", "type": "http", "matched-at": "http://example.com/a",
         "info": {"name": "Planted match", "severity": "high",
                  "classification": {"cve-id": ["CVE-2025-12345", "not-a-cve"],
                                     "cwe-id": ["CWE-79"]}}, "matcher-name": "body"}
TEMPLATE = {"id": "test-structured-http", "info": {"name": "Test", "author": "test",
             "severity": "info"}, "http": [{"method": "GET", "path": ["{{BaseURL}}/planted"],
             "matchers": [{"type": "word", "words": ["planted-vulnerability"]}]}]}


class ProcessTests(unittest.TestCase):
    def test_capture_exit_and_separate_diagnostics(self):
        result = run_process([sys.executable, "-c", "import sys;print('result');print('error',file=sys.stderr)"])
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.stdout.strip(), "result")
        self.assertEqual(result.stderr.strip(), "error")

    def test_nonzero_is_not_clean(self):
        result = run_process([sys.executable, "-c", "raise SystemExit(3)"])
        self.assertEqual((result.status, result.returncode), ("error", 3))

    def test_timeout(self):
        start = time.monotonic()
        result = run_process([sys.executable, "-c", "import time;time.sleep(10)"], timeout=0.15)
        self.assertEqual(result.status, "timeout")
        self.assertLess(time.monotonic() - start, 2)

    def test_cancel(self):
        canceled = threading.Event()
        timer = threading.Timer(0.15, canceled.set)
        timer.start()
        try:
            result = run_process([sys.executable, "-c", "import time;time.sleep(10)"],
                                 cancel_check=canceled.is_set)
        finally:
            timer.join()
        self.assertEqual(result.status, "canceled")

    def test_output_bound_and_both_pipes_drained(self):
        result = run_process([sys.executable, "-c",
            "import os;os.write(1,b'x'*100000);os.write(2,b'y'*100000)"], max_output=1024)
        self.assertEqual(result.status, "output_limit")
        self.assertLessEqual(len(result.stdout) + len(result.stderr), 1024)

    def test_missing_binary(self):
        self.assertEqual(run_process(["/missing-scriptsentry-binary"]).status, "error")

    def test_no_credentials_or_proxy_in_environment(self):
        with patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "secret", "HTTPS_PROXY": "http://evil"}):
            env = engine_environment("/tmp/isolated")
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("HTTPS_PROXY", env)
        self.assertEqual(env["HOME"], "/tmp/isolated")


class ScopeTests(unittest.TestCase):
    def test_pinned_resolution(self):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]
        with patch("socket.getaddrinfo", return_value=answers):
            scope = pin_target("http://example.com")
        self.assertEqual(scope["ips"], SCOPE["ips"])

    def test_mixed_dns_rejected(self):
        answers = [(socket.AF_INET, 1, 6, "", (ip, 80)) for ip in ["93.184.216.34", "127.0.0.1"]]
        with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "0"}), \
                patch("socket.getaddrinfo", return_value=answers), self.assertRaises(ValueError):
            pin_target("http://example.com")

    def test_metadata_aliases_always_refused(self):
        aliases = ["169.254.169.254", "::ffff:169.254.169.254", "0xa9fea9fe", "2852039166",
                   "metadata.google.internal", "metadata"]
        with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}):
            for host in aliases:
                with self.subTest(host=host):
                    self.assertFalse(is_safe_destination(host)[0])

    def test_metadata_dns_refused_in_lab_native_and_external(self):
        answers = [(socket.AF_INET, 1, 6, "", ("169.254.169.254", 80))]
        with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}), \
                patch("socket.getaddrinfo", return_value=answers):
            self.assertFalse(is_safe_destination("alias.example")[0])
            self.assertFalse(_validate_and_pin("http://alias.example")[0])
            with self.assertRaises(ValueError):
                pin_target("http://alias.example")

    def test_bad_targets_fail_closed(self):
        for url in ["file:///etc/passwd", "http://user:pass@example.com", "http://-sV", "http://a:99999"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                pin_target(url)

    def test_dns_failure_is_not_a_public_target(self):
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("no dns")), self.assertRaises(ValueError):
            pin_target("example.invalid")

    def test_proxy_permits_only_pinned_origin_and_never_metadata(self):
        import requests
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"planted-vulnerability")
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        scope = {**SCOPE, "port": server.server_port, "ips": ["127.0.0.1"]}
        try:
            with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}), ScopeProxy(scope) as proxy:
                client = requests.Session()
                client.trust_env = False
                client.proxies = {"http": proxy.url, "https": proxy.url}
                result = client.get(f"http://example.com:{server.server_port}/a", timeout=2)
                self.assertEqual(result.text, "planted-vulnerability")
                for url in ["http://169.254.169.254/", "http://example.com:80/", "http://evil.example/"]:
                    self.assertEqual(client.get(url, timeout=2).status_code, 403)
                self.assertEqual(proxy.connections, 1)
                self.assertEqual(proxy.blocked, 3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_connect_scope(self):
        with ScopeProxy(SCOPE) as proxy, socket.create_connection(("127.0.0.1", proxy.server.server_port)) as client:
            client.sendall(b"CONNECT 169.254.169.254:443 HTTP/1.0\r\n\r\n")
            self.assertIn(b"403", client.recv(1024))
            self.assertEqual(proxy.connections, 0)


class TemplateTests(unittest.TestCase):
    def test_structured_http_accepted(self):
        self.assertEqual(screen_template(TEMPLATE), "")

    def test_unsafe_protocols_rejected(self):
        for key in ("flow", "javascript", "code", "headless", "dns", "tcp", "file", "workflows"):
            with self.subTest(key=key):
                self.assertTrue(screen_template({**TEMPLATE, key: []}))

    def test_raw_or_unsafe_http_rejected(self):
        for field in ("raw", "unsafe", "race", "threads"):
            data = copy.deepcopy(TEMPLATE)
            data["http"][0][field] = True
            self.assertTrue(screen_template(data))

    def test_out_of_scope_paths(self):
        for path in ["http://169.254.169.254/", "{{BaseURL}}.evil.com/", "{{RootURL}}:80/a", "//evil.com"]:
            data = copy.deepcopy(TEMPLATE)
            data["http"][0]["path"] = [path]
            self.assertTrue(screen_template(data))

    def test_oast_intrusive_and_file_payloads(self):
        for tag in ("dos", "bruteforce", "oast"):
            data = copy.deepcopy(TEMPLATE)
            data["info"]["tags"] = tag
            self.assertTrue(screen_template(data))
        data = copy.deepcopy(TEMPLATE)
        data["http"][0]["payloads"] = {"password": "/etc/passwd"}
        self.assertTrue(screen_template(data))

    def test_stage_records_hashes_and_exclusions(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML optional")
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as dest:
            Path(root, "good.yaml").write_text(yaml.safe_dump(TEMPLATE))
            Path(root, "bad.yaml").write_text(yaml.safe_dump({**TEMPLATE, "code": []}))
            result = stage_templates(root, dest)
            self.assertEqual(result["accepted"], 1)
            self.assertEqual(sum(result["rejected"].values()), 1)
            self.assertEqual(len(result["manifest_sha256"]), 64)
            self.assertEqual(len(list(Path(dest).glob("*.yaml"))), 1)

    def test_empty_library_is_not_clean_scan(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as dest, self.assertRaises(ValueError):
            stage_templates(root, dest)

    def test_host_forwarded_probes_and_invalid_methods_rejected(self):
        for header in ("Host", "X-Forwarded-For", "Forwarded"):
            data = copy.deepcopy(TEMPLATE)
            data["http"][0]["headers"] = {header: "169.254.169.254"}
            self.assertEqual(screen_template(data), "host_or_forwarded_probe")
        data = copy.deepcopy(TEMPLATE)
        data["http"][0]["method"] = ["GET"]
        self.assertTrue(screen_template(data))


class ParsingTests(unittest.TestCase):
    def test_nmap_inventory_not_cve(self):
        detail, findings = parse_nmap(XML, SCOPE)
        self.assertEqual(len(findings), 1)
        self.assertEqual(detail["open"][0]["version"], "1.2")
        self.assertEqual(findings[0]["severity"], "INFO")
        self.assertEqual(findings[0]["cwe"], "")

    def test_nmap_reject_incomplete_entities_and_wrong_host(self):
        for xml in ["garbage", XML.replace('exit="success"', 'exit="error"'),
                    XML.replace("<host>", '<host timedout="true">'),
                    XML.replace("93.184.216.34", "169.254.169.254"), "<!ENTITY x 'secret'>" + XML]:
            with self.subTest(xml=xml[:40]), self.assertRaises((ValueError, ET.ParseError)):
                parse_nmap(xml, SCOPE)

    def test_nuclei_mapping_and_identifiers(self):
        findings, invalid = parse_nuclei(json.dumps(MATCH), SCOPE)
        self.assertEqual(invalid, 0)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[0]["cve"], ["CVE-2025-12345"])
        self.assertEqual(findings[0]["cwe"], "CWE-79")
        self.assertEqual(findings[0]["confidence"], "medium")

    def test_nuclei_does_not_invent_cve(self):
        match = {**MATCH, "info": {"name": "panel", "severity": "info"}}
        findings, _ = parse_nuclei(json.dumps(match), SCOPE)
        self.assertEqual(findings[0]["cve"], [])
        self.assertEqual(findings[0]["cwe"], "")

    def test_nuclei_invalid_lines_and_scope_rejected(self):
        for line in ["not json", "[]", json.dumps({**MATCH, "matched-at": "http://169.254.169.254/"}),
                     json.dumps({**MATCH, "type": "code"})]:
            findings, invalid = parse_nuclei(line, SCOPE)
            self.assertFalse(findings)
            self.assertEqual(invalid, 1)


class AdapterTests(unittest.TestCase):
    def test_selection_is_explicit_and_native_is_retained(self):
        self.assertEqual(resolve_engines(), ["native"])
        self.assertEqual(resolve_engines(["nuclei", "nmap"]), ["native", "nmap", "nuclei"])
        for bad in [[], "nmap", ["--script=all"], [None]]:
            with self.assertRaises(ValueError):
                resolve_engines(bad)

    def test_argv_fixed_and_ip_pinned(self):
        argv = _argv_nmap("/bin/nmap", SCOPE, "thorough", 50)
        self.assertEqual(argv[-1], SCOPE["ips"][0])
        self.assertIn("1-65535", argv)
        self.assertNotIn("-sS", argv)
        self.assertNotIn("--script", argv)
        argv = _argv_nuclei("/bin/nuclei", SCOPE, "/templates", "http://127.0.0.1:1234", 2.5)
        for flag in ("-duc", "-ni", "-dr", "-pi", "-pt"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("-rl") + 1], "2")

    def test_missing_engine_reports_gap(self):
        with patch("core.scan_engines.pin_target", return_value=SCOPE), \
                patch("core.scan_engines.binary_path", return_value=None):
            detail, findings = run_engine("nmap", SCOPE["url"])
        self.assertEqual(detail["status"], "unavailable")
        self.assertFalse(findings)

    def test_metadata_never_spawns_process(self):
        with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}), \
                patch("core.scan_engines.run_process") as run:
            detail, findings = run_engine("nmap", "http://169.254.169.254")
        run.assert_not_called()
        self.assertEqual(detail["status"], "blocked")
        self.assertFalse(findings)

    def test_nmap_success_and_timeout_contract(self):
        for status in ("complete", "timeout", "error"):
            with patch("core.scan_engines.pin_target", return_value=SCOPE), \
                    patch("core.scan_engines.binary_path", return_value="/bin/nmap"), \
                    patch("core.scan_engines.run_process", return_value=ProcessResult(status, XML)):
                detail, findings = run_engine("nmap", SCOPE["url"])
            self.assertEqual(detail["status"], status)
            self.assertEqual(len(findings), 1 if status == "complete" else 0)

    def test_nuclei_success_partial_timeout_and_validation_failure(self):
        from core.engine_scope import ScopeProxy as RealScopeProxy
        class ConnectedProxy(RealScopeProxy):
            def __enter__(self):
                self.upstream_connected = 1  # parser/process fixture, not a real engine test
                return super().__enter__()
        for status, invalid in (("complete", False), ("complete", True), ("timeout", False)):
            raw = json.dumps(MATCH) + ("\nnot-json" if invalid else "")
            results = [ProcessResult("complete", "v3.test"), ProcessResult("complete"),
                       ProcessResult(status, raw)]
            with self.subTest(status=status, invalid=invalid), \
                    patch("core.scan_engines.pin_target", return_value=SCOPE), \
                    patch("core.scan_engines.binary_path", return_value="/bin/nuclei"), \
                    patch("core.scan_engines.stage_templates", return_value={"accepted": 1}), \
                    patch("core.scan_engines.ScopeProxy", ConnectedProxy), \
                    patch("core.scan_engines.run_process", side_effect=results):
                detail, findings = run_engine("nuclei", SCOPE["url"])
            self.assertEqual(detail["status"], "partial" if invalid else status)
            self.assertEqual(len(findings), 1)
            self.assertEqual(detail["findings"], 1)
        with patch("core.scan_engines.pin_target", return_value=SCOPE), \
                patch("core.scan_engines.binary_path", return_value="/bin/nuclei"), \
                patch("core.scan_engines.stage_templates", return_value={"accepted": 1}), \
                patch("core.scan_engines.run_process", side_effect=[
                    ProcessResult("complete", "v3.test"), ProcessResult("error", stderr="invalid YAML")]) as run:
            detail, findings = run_engine("nuclei", SCOPE["url"])
        self.assertEqual(run.call_count, 2)  # no scan after failed validation
        self.assertEqual(detail["status"], "error")
        self.assertFalse(findings)

    def test_success_exit_with_no_upstream_contact_is_partial(self):
        for raw in ("", json.dumps(MATCH)):
            with self.subTest(raw=bool(raw)), \
                    patch("core.scan_engines.pin_target", return_value=SCOPE), \
                    patch("core.scan_engines.binary_path", return_value="/bin/nuclei"), \
                    patch("core.scan_engines.stage_templates", return_value={"accepted": 1}), \
                    patch("core.scan_engines.run_process", side_effect=[
                        ProcessResult("complete", "v3.test"), ProcessResult("complete"),
                        ProcessResult("complete", raw)]):
                detail, _ = run_engine("nuclei", SCOPE["url"])
            self.assertEqual(detail["status"], "partial")
            self.assertIn("No upstream connection", detail["reason"])

    def test_nuclei_fractional_rate_is_not_rounded_up(self):
        with patch("core.scan_engines.pin_target", return_value=SCOPE), \
                patch("core.scan_engines.binary_path", return_value="/bin/nuclei"), \
                patch("core.scan_engines.run_process") as run:
            detail, _ = run_engine("nuclei", SCOPE["url"], rps=0.5)
        self.assertEqual(detail["status"], "error")
        run.assert_not_called()

    def test_native_tls_never_opens_metadata_socket(self):
        from core.recon import tls_inspection
        with patch.dict(os.environ, {"SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1"}), \
                patch("socket.create_connection") as connect:
            detail = tls_inspection("169.254.169.254")
        connect.assert_not_called()
        self.assertFalse(detail["tls"])
        self.assertIn("metadata", detail["error"])

    def test_cancel_propagates(self):
        with self.assertRaisesRegex(RuntimeError, "canceled"):
            run_engine("nmap", SCOPE["url"], cancel_check=lambda: True)

    def test_health_does_not_spawn(self):
        with patch("core.scan_engines.binary_path", return_value=None):
            health = engine_health()
        self.assertTrue(health["native"]["available"])
        self.assertFalse(health["nmap"]["available"])

    def test_orchestrator_native_fallback_and_provenance(self):
        from core.vapt_service import run_vapt
        native = {"id": "native_finding", "title": "Native check", "severity": "INFO"}
        with patch("core.vapt_service.recon.run_recon", return_value=({}, [native])), \
                patch("core.scan_engines.run_engine", return_value=(
                    {"engine": "nmap", "status": "unavailable", "reason": "missing"}, [])):
            report = run_vapt("http://example.com", scan_type="recon", engines=["nmap"])
        self.assertEqual(report["engines"]["nmap"]["status"], "unavailable")
        self.assertEqual(report["coverage_warnings"], ["nmap: missing"])
        self.assertEqual(report["findings"][0]["engine"], "native")

    def test_dedup_preserves_distinct_engine_and_location(self):
        from core.vapt_report import deduplicate
        f = {"id": "test", "title": "Same", "evidence": "same"}
        self.assertEqual(len(deduplicate([f, {**f, "engine": "nuclei"}, {**f, "location": "/two"}])), 3)


if __name__ == "__main__":
    unittest.main()
