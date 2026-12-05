"""Per-scan evidence archive.

A report states conclusions: "missing CSP", "port 8080 open", "/admin exists".
Verifying one by hand means fetching the target again -- by which time it may
have changed -- or trusting the tool. This module keeps the phase-level
evidence the conclusions were drawn from, next to the report, so a reviewer can
check the claim against what the engine actually saw.

What it is
----------
An **audit artifact**. Each phase's structured detail (response headers, TLS
record, port banners, soft-404 rejections, fuzz hits) is written as one JSON
file, plus a ``manifest.json`` recording the target, the module list, per-phase
file sizes and SHA-256 digests, and the finding count per phase.

What it is not
--------------
Not a resume mechanism, and that is a deliberate scope decision. The phases are
individually bounded by the profile caps and finish in seconds; a checkpoint
that could restart mid-scan would need every phase to be incremental and
idempotent, adding real complexity and new failure modes for a benefit no
operator can observe. What an interrupted scan genuinely needs is to be
*diagnosable* -- which phase died, what the completed phases found -- and the
manifest records exactly that.

Failure policy
--------------
Evidence is a convenience; the scan is the deliverable. Every entry point
swallows its own errors and reports them through the manifest. A full disk must
never cost the operator their findings.
"""
from __future__ import annotations

import hashlib
import json
import os
import time

#: Phases that produce structured detail worth archiving. `js` is included
#: because its findings point at files, and the archived scan context is what
#: lets a reviewer re-fetch the same script.
EVIDENCE_PHASES = ("recon", "vuln", "fuzz", "js")


def _jsonable(value):
    """Best-effort JSON conversion.

    Phase details are dicts of primitives in practice, but a caller may hand us
    a request object or a socket address. Serialising something readable beats
    dropping the file -- evidence with a lossy field is still evidence.
    """
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        pass
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


class EvidenceWriter:
    """Writes phase detail into one directory. Never raises into the caller."""

    def __init__(self, directory, meta=None):
        self.directory = str(directory)
        self.meta = dict(meta or {})
        self.phases = []
        self.error = ""
        self._ok = True

    def _record(self, entry):
        self.phases.append(entry)

    def phase(self, name, detail):
        """Write one phase's detail as ``<name>.json``."""
        if not self._ok:
            return
        try:
            os.makedirs(self.directory, exist_ok=True)
            payload = json.dumps(_jsonable(detail), indent=2, sort_keys=True)
            data = payload.encode("utf-8")
            path = os.path.join(self.directory, f"{name}.json")
            with open(path, "wb") as fh:
                fh.write(data)
            self._record({
                "name": name, "status": "complete", "file": f"{name}.json",
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            })
        except Exception as exc:  # noqa: BLE001 - evidence must not fail a scan
            self._fail(name, str(exc))

    def fail(self, name, error):
        """Record a phase that died, so the scan is diagnosable afterwards."""
        self._fail(name, error)

    def _fail(self, name, error):
        self._ok = False
        self.error = self.error or f"{name}: {error}"
        self._record({"name": name, "status": "failed", "error": str(error)[:500]})

    def finish(self):
        """Write the manifest and return it. Never raises."""
        manifest = {
            "written": self._ok,
            "directory": os.path.abspath(self.directory),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "phases": self.phases,
            "error": self.error,
        }
        manifest.update(_jsonable(self.meta))
        try:
            os.makedirs(self.directory, exist_ok=True)
            with open(os.path.join(self.directory, "manifest.json"), "w",
                      encoding="utf-8") as fh:
                json.dump(manifest, fh, indent=2, sort_keys=True)
        except Exception as exc:  # noqa: BLE001
            manifest["written"] = False
            manifest["error"] = manifest.get("error") or str(exc)
        return manifest


def summary(manifest):
    """The compact form that goes into the report (paths, not content)."""
    if not manifest:
        return None
    return {
        "directory": manifest.get("directory", ""),
        "files": [p.get("file") for p in manifest.get("phases", [])
                  if p.get("status") == "complete" and p.get("file")],
        "failed_phases": [p.get("name") for p in manifest.get("phases", [])
                          if p.get("status") == "failed"],
    }


def collect(report, directory):
    """Archive every phase present in ``report``. Returns the manifest.

    Called after a scan finishes, so a crash in the middle of a scan cannot
    produce evidence -- which is why the failure record exists instead.
    """
    try:
        meta = {
            "target": (report or {}).get("target", ""),
            "scan_type": (report or {}).get("scan_type", ""),
            "profile": (report or {}).get("profile", ""),
            "risk_score": (report or {}).get("risk_score"),
            "verdict": (report or {}).get("verdict", ""),
            "findings_by_phase": {},
        }
        for finding in (report or {}).get("findings") or []:
            if isinstance(finding, dict):
                phase = str(finding.get("phase") or "unknown")
                meta["findings_by_phase"][phase] = meta["findings_by_phase"].get(phase, 0) + 1
        writer = EvidenceWriter(directory, meta=meta)
        for phase in EVIDENCE_PHASES:
            detail = (report or {}).get(phase)
            if detail:
                writer.phase(phase, detail)
        return writer.finish()
    except Exception as exc:  # noqa: BLE001 - never fail the scan
        return {"written": False, "error": str(exc)[:500],
                "directory": str(directory), "phases": []}
