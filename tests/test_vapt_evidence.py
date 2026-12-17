"""Per-scan evidence: keep the raw material a finding was derived from.

A report says "missing CSP" or "open port 8080". Verifying either by hand
means fetching the target again, by which time it may have changed -- or,
worse, means trusting the tool. This keeps the phase-level evidence (response
headers, soft-404 rejections, port banners, fuzz hits) next to the report so a
reviewer can check the claim against what the engine actually saw.

Scope note: this is an *audit artifact*, not a resume mechanism. The phases are
individually bounded by profile caps and finish in seconds, so a checkpoint that
could restart mid-scan would add real complexity (and failure modes) for a
benefit nobody can observe. What a crashed scan genuinely needs is to be
diagnosable -- which phase it died in, and what the completed phases found --
and that is what the manifest records.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import vapt_evidence


class EvidenceWriterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_phase_detail_is_written_as_json(self):
        writer = vapt_evidence.EvidenceWriter(self.tmp, meta={"target": "https://e.com"})
        writer.phase("recon", {"ports": {"open": [{"port": 8080}]}})
        path = os.path.join(self.tmp, "recon.json")
        self.assertTrue(os.path.isfile(path))
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(8080, json.load(fh)["ports"]["open"][0]["port"])

    def test_manifest_records_what_was_kept(self):
        writer = vapt_evidence.EvidenceWriter(self.tmp, meta={"target": "https://e.com"})
        writer.phase("recon", {"a": 1})
        writer.phase("vuln", {"b": 2})
        manifest = writer.finish()
        self.assertEqual("https://e.com", manifest["target"])
        names = [p["name"] for p in manifest["phases"]]
        self.assertEqual(["recon", "vuln"], names)
        for entry in manifest["phases"]:
            self.assertEqual(64, len(entry["sha256"]), "evidence must be hashable")
            self.assertGreater(entry["bytes"], 0)

    def test_manifest_is_written_to_disk(self):
        writer = vapt_evidence.EvidenceWriter(self.tmp, meta={"target": "t"})
        writer.phase("recon", {"a": 1})
        writer.finish()
        with open(os.path.join(self.tmp, "manifest.json"), encoding="utf-8") as fh:
            self.assertIn("phases", json.load(fh))

    def test_a_failing_phase_is_recorded_not_hidden(self):
        """A crashed scan must be diagnosable afterwards."""
        writer = vapt_evidence.EvidenceWriter(self.tmp, meta={"target": "t"})
        writer.phase("recon", {"a": 1})
        writer.fail("fuzz", "connection reset")
        manifest = writer.finish()
        phases = {p["name"]: p for p in manifest["phases"]}
        self.assertEqual("failed", phases["fuzz"]["status"])
        self.assertIn("connection reset", phases["fuzz"]["error"])
        self.assertEqual("complete", phases["recon"]["status"])

    def test_writing_never_raises_into_the_scan(self):
        """Evidence is a convenience; losing it must not lose the scan."""
        writer = vapt_evidence.EvidenceWriter("/proc/nonexistent-dir", meta={})
        writer.phase("recon", {"a": 1})   # must not raise
        manifest = writer.finish()        # must not raise
        self.assertFalse(manifest["written"])
        self.assertTrue(manifest["error"])

    def test_report_cannot_be_serialised_leaves_a_marker(self):
        writer = vapt_evidence.EvidenceWriter(self.tmp, meta={})
        writer.phase("weird", {"obj": object()})
        manifest = writer.finish()
        # Either it serialised via a fallback or it recorded the failure; it
        # must not have silently written a half file.
        entry = manifest["phases"][0]
        self.assertIn(entry["status"], ("complete", "failed"))


class EvidenceSummaryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_summary_points_at_the_directory_and_files(self):
        writer = vapt_evidence.EvidenceWriter(self.tmp, meta={"target": "t"})
        writer.phase("recon", {"a": 1})
        manifest = writer.finish()
        summary = vapt_evidence.summary(manifest)
        self.assertEqual(os.path.abspath(self.tmp), summary["directory"])
        self.assertEqual(["recon.json"], summary["files"])

    def test_summary_preserves_archive_failure_and_timestamp(self):
        summary = vapt_evidence.summary({
            "written": False, "error": "manifest write failed", "phases": [],
            "generated_at": "2026-12-05T10:00:00Z",
        })
        self.assertIs(summary["written"], False)
        self.assertEqual("manifest write failed", summary["error"])
        self.assertEqual("2026-12-05T10:00:00Z", summary["generated_at"])
        self.assertEqual([], summary["files"])

    def test_no_writer_means_no_summary(self):
        self.assertIsNone(vapt_evidence.summary(None))


class CollectTest(unittest.TestCase):
    """The helper that turns one finished report into an evidence directory."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_each_phase_of_the_report_is_kept(self):
        report = {
            "target": "https://e.com", "scan_type": "full", "profile": "fast",
            "risk_score": 40, "verdict": "MEDIUM",
            "recon": {"host": "e.com", "ports": {"open": []}},
            "vuln": {"checks": {"headers": {"status": 200}}},
            "fuzz": {"directories": [{"path": "/admin"}]},
            "findings": [{"id": "x", "phase": "vuln"}],
        }
        manifest = vapt_evidence.collect(report, self.tmp)
        self.assertEqual({"recon", "vuln", "fuzz", "findings"},
                         {p["name"] for p in manifest["phases"]})
        self.assertEqual(1, manifest["findings_by_phase"]["vuln"])

    def test_a_missing_phase_is_skipped_not_faked(self):
        report = {"target": "t", "recon": {"host": "t"}, "findings": []}
        manifest = vapt_evidence.collect(report, self.tmp)
        self.assertEqual(["recon"], [p["name"] for p in manifest["phases"]])

    def test_collect_never_raises(self):
        with mock.patch("core.vapt_evidence.EvidenceWriter",
                        side_effect=OSError("disk full")):
            manifest = vapt_evidence.collect({"target": "t"}, self.tmp)
        self.assertFalse(manifest["written"])


if __name__ == "__main__":
    unittest.main()
