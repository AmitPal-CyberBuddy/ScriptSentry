"""Controlled correlation truth set; no remote scanning or inferred CVE claims."""
import copy
import hashlib
import json
import os
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from core.history import fingerprint
from core.vapt_correlation import annotate_evidence, canonical_location
from core.vapt_evidence import collect, verify
from core.vapt_report import (annotate_triage, build_consolidated, normalize_report,
                              render_csv, render_html, render_json, render_txt)


def observation(engine="native", location="https://example.com/.env", rule="sensitive_file"):
    return {"id": rule, "phase": "vuln", "engine": engine, "location": location,
            "title": "Exposure signal", "severity": "HIGH", "confidence": "medium",
            "evidence": "Planted fixture content", "cwe": "CWE-200"}


class CorrelationTest(unittest.TestCase):
    def test_cross_engine_exact_endpoint_is_related_not_confirmed(self):
        findings = [observation(), observation("nuclei", rule="nuclei:env")]
        before = copy.deepcopy(findings)
        related = annotate_evidence(findings, "https://example.com")
        self.assertEqual(len(related), 1)
        self.assertEqual(related[0]["engines"], ["native", "nuclei"])
        self.assertEqual(related[0]["kind"], "same_endpoint")
        self.assertIn("not proof", related[0]["interpretation"])
        self.assertEqual(len(related[0]["evidence_ids"]), 2)
        for old, new in zip(before, findings, strict=True):
            for key, value in old.items():
                self.assertEqual(new[key], value)
            self.assertNotIn("triage_status", new)

    def test_controlled_pair_truth_set(self):
        # 3 positive pairs, 8 negatives. These measure identity grouping only,
        # not vulnerability detection accuracy or independent corroboration.
        cases = [
            ("https://example.com:443/.env", "https://EXAMPLE.com/.env", True),
            ("http://example.com", "http://example.com:80/", True),
            ("tcp://[::1]:8080", "tcp://[0:0:0:0:0:0:0:1]:8080", True),
            ("https://example.com/.env", "https://example.com/config", False),
            ("https://example.com/A", "https://example.com/a", False),
            ("https://example.com/a?x=1", "https://example.com/a?x=2", False),
            ("http://example.com/a", "https://example.com/a", False),
            ("http://example.com/a", "http://other.example/a", False),
            ("http://example.com/a", "http://93.184.216.34/a", False),
            ("tcp://example.com:80", "tcp://example.com:8080", False),
            ("http://example.com/a", "http://example.com/a#fragment", False),
        ]
        tp = fp = fn = 0
        for left, right, expected in cases:
            with self.subTest(left=left, right=right):
                findings = [observation(location=left), observation("nuclei", right)]
                actual = bool(annotate_evidence(findings, "http://example.com"))
                tp += int(actual and expected)
                fp += int(actual and not expected)
                fn += int(not actual and expected)
                self.assertEqual(actual, expected)
        self.assertEqual((tp, fp, fn), (3, 0, 0))

    def test_same_engine_is_not_cross_engine_support(self):
        findings = [observation(), observation(rule="another-rule")]
        self.assertFalse(annotate_evidence(findings, "https://example.com"))

    def test_missing_locations_and_cwe_alone_never_group(self):
        findings = [observation(), observation("nuclei")]
        for f in findings:
            f.pop("location")
        self.assertFalse(annotate_evidence(findings, "https://example.com"))

    def test_id_stable_under_order_triage_severity_and_timestamps(self):
        findings = [observation(), observation("nuclei")]
        first = annotate_evidence(findings, "https://example.com")
        ids = [f["evidence_id"] for f in findings]
        for f in findings:
            f.update(severity="LOW", triage_status="confirmed", timestamp="tomorrow")
        self.assertEqual(annotate_evidence(list(reversed(findings)), "https://example.com"), first)
        self.assertEqual(ids, [f["evidence_id"] for f in findings])

    def test_changed_evidence_target_engine_or_endpoint_changes_id(self):
        original = observation()
        annotate_evidence([original], "https://example.com")
        for changes, target in [({"evidence": "changed"}, "https://example.com"),
                                ({"location": "https://example.com/other"}, "https://example.com"),
                                ({"engine": "nuclei"}, "https://example.com"),
                                ({}, "https://other.example")]:
            altered = {**original, **changes}
            annotate_evidence([altered], target)
            self.assertNotEqual(original["evidence_id"], altered["evidence_id"])

    def test_stale_relationship_is_removed(self):
        f = {**observation(), "correlation_id": "attacker-supplied"}
        self.assertFalse(annotate_evidence([f], "https://example.com"))
        self.assertNotIn("correlation_id", f)

    def test_unsafe_locations_not_used(self):
        for location in ("file:///etc/passwd", "https://u:p@example.com/", "not a url",
                         "https://example.com:99999/", "tcp://example.com", None):
            with self.subTest(location=location):
                self.assertEqual(canonical_location(location), "")

    def test_scoring_and_findings_remain_separate(self):
        findings = [observation(), observation("nuclei")]
        report = build_consolidated("https://example.com", "vuln", "fast", extra_findings=findings)
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(len(report["related_observations"]), 1)
        self.assertTrue(all(f["triage_status"] == "needs_review" for f in report["findings"]))
        self.assertEqual(report["risk_score"], 22)  # unchanged HIGH x2 formula

    def test_exports_and_import_recompute_relationships(self):
        report = build_consolidated("https://example.com", "vuln", "fast",
                                    extra_findings=[observation(), observation("nuclei")])
        evidence_id = report["findings"][0]["evidence_id"]
        for renderer in (render_html, render_txt, render_json, render_csv):
            self.assertIn(evidence_id, renderer(report))
        report["related_observations"] = [{"id": "fake-confirmation"}]
        normalized = normalize_report(report)
        self.assertNotEqual(normalized["related_observations"][0]["id"], "fake-confirmation")

    def test_html_escapes_locations(self):
        f = observation(location='https://example.com/<script>alert(1)</script>')
        report = build_consolidated("https://example.com", "vuln", "fast", extra_findings=[f])
        text = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", text)
        self.assertIn("&lt;script&gt;", text)


class ScopedTriageTest(unittest.TestCase):
    def test_different_locations_engines_and_case_have_distinct_decisions(self):
        original = observation()
        for changed in [observation(location="https://other.example/.env"),
                        observation(location="https://example.com/.ENV"), observation("nuclei"),
                        {**original, "matcher_name": "different-matcher"}]:
            self.assertNotEqual(fingerprint(original), fingerprint(changed))
            annotate_triage([changed], {fingerprint(original): {"status": "confirmed"}})
            self.assertEqual(changed["triage_status"], "needs_review")

    def test_evidence_change_keeps_scoped_triage_identity(self):
        self.assertEqual(fingerprint(observation()), fingerprint({**observation(), "evidence": "updated"}))

    def test_legacy_identity_stays_byte_identical(self):
        f = {"id": "missing_csp", "phase": "vuln", "title": "Missing CSP"}
        expected = hashlib.sha1(b"vapt|missing_csp|vuln|missing csp").hexdigest()
        self.assertEqual(fingerprint(f), expected)


class OfflineVerificationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = build_consolidated("https://example.com", "vuln", "fast",
            extra_findings=[observation(), observation("nuclei")])
        self.manifest = collect(self.report, self.root)

    def test_findings_and_related_groups_are_archived_and_verifiable(self):
        with patch("socket.create_connection", side_effect=AssertionError("must stay offline")):
            result = verify(self.root)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["checked"], 2)
        findings = json.loads((self.root / "findings.json").read_text())
        self.assertEqual(findings[0]["evidence_id"], self.report["findings"][0]["evidence_id"])

    def test_same_length_tampering_is_detected_by_hash(self):
        path = self.root / "findings.json"
        text = path.read_text().replace("Exposure signal", "Tampered signal")
        self.assertEqual(len(text.encode()), path.stat().st_size)
        path.write_text(text)
        result = verify(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("hash mismatch" in e for e in result["errors"]))

    def test_missing_file_is_not_valid(self):
        (self.root / "findings.json").unlink()
        self.assertFalse(verify(self.root)["ok"])

    def test_manifest_traversal_and_duplicates_rejected(self):
        for file in ("../outside.json", "/etc/passwd.json", "..\\outside.json", "manifest.json"):
            manifest = copy.deepcopy(self.manifest)
            manifest["phases"][0]["file"] = file
            (self.root / "manifest.json").write_text(json.dumps(manifest))
            self.assertFalse(verify(self.root)["ok"])
        manifest["phases"][0] = self.manifest["phases"][0]
        manifest["phases"].append(self.manifest["phases"][0])
        (self.root / "manifest.json").write_text(json.dumps(manifest))
        self.assertFalse(verify(self.root)["ok"])

    def test_symlinked_evidence_is_not_followed(self):
        with tempfile.TemporaryDirectory() as other:
            file = Path(other, "copy.json")
            file.write_bytes((self.root / "findings.json").read_bytes())
            (self.root / "findings.json").unlink()
            (self.root / "findings.json").symlink_to(file)
            self.assertFalse(verify(self.root)["ok"])

    def test_verifier_cli_exit_codes(self):
        command = [sys.executable, "-m", "core.vapt_evidence", str(self.root)]
        good = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertTrue(json.loads(good.stdout)["ok"])
        (self.root / "findings.json").unlink()
        bad = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        self.assertEqual(bad.returncode, 1)
        self.assertFalse(json.loads(bad.stdout)["ok"])

    def test_malformed_manifest_fails_without_raising(self):
        for content in ("[]", "null", "bad json", '{"phases": []}',
                        '{"phases": [null]}', '{"phases": [1]}'):
            (self.root / "manifest.json").write_text(content)
            self.assertFalse(verify(self.root)["ok"])


if __name__ == "__main__":
    unittest.main()
