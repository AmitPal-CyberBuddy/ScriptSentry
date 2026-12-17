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
Not a resume mechanism. Archives are collected after a scan completes; they
cannot recover a process killed mid-scan. EvidenceWriter.fail() can describe a
known failure when called explicitly, but does not provide checkpoints. External
engine scans can take minutes; durable incremental resume remains future work.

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
EVIDENCE_PHASES = ("recon", "vuln", "fuzz", "js", "engines", "findings", "related_observations", "authentication")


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
        "written": manifest.get("written"),
        "error": manifest.get("error", ""),
        "generated_at": manifest.get("generated_at", ""),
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


def verify(directory):
    """Verify the archived byte counts/hashes offline; no network or re-scanning.

    This detects missing/changed files, NOT malicious rewriting of both the
    files and manifest. The manifest is an integrity inventory, not a signature.
    Never follow symlinks or file paths supplied by an untrusted manifest.
    """
    from pathlib import Path
    root = Path(directory)
    result = {"ok": False, "checked": 0, "errors": []}
    try:
        manifest_path = root / "manifest.json"
        if manifest_path.is_symlink() or manifest_path.stat().st_size > 1024 * 1024:
            raise ValueError("Invalid or oversized manifest")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("Manifest must be an object")
        phases = manifest.get("phases")
        if not isinstance(phases, list) or not phases or len(phases) > 100:
            raise ValueError("Manifest must list 1..100 evidence files")
        if manifest.get("written") is not True:
            result["errors"].append("Archive creation was not complete")
        seen = set()
        for entry in phases:
            if not isinstance(entry, dict) or entry.get("status") != "complete":
                result["errors"].append("Incomplete evidence entry")
                continue
            name = entry.get("file")
            if (not isinstance(name, str) or not name.endswith(".json")
                    or name != os.path.basename(name) or "/" in name or "\\" in name
                    or name in ("manifest.json", ".json") or name in seen):
                result["errors"].append("Unsafe or duplicate evidence filename")
                continue
            seen.add(name)
            path = root / name
            try:
                if path.is_symlink() or not path.is_file():
                    raise ValueError("Missing, non-file or symlinked evidence")
                expected = entry.get("bytes")
                if type(expected) is not int or not 0 <= expected <= 128 * 1024 * 1024:
                    raise ValueError("Invalid evidence size")
                if path.stat().st_size != expected:
                    raise ValueError("Evidence size mismatch")
                digest = hashlib.sha256()
                count = 0
                with path.open("rb") as handle:
                    while chunk := handle.read(65536):
                        count += len(chunk)
                        if count > expected:
                            raise ValueError("Evidence changed while reading")
                        digest.update(chunk)
                if count != expected or digest.hexdigest() != entry.get("sha256"):
                    raise ValueError("Evidence hash mismatch")
                result["checked"] += 1
            except (OSError, ValueError) as exc:
                result["errors"].append(f"{name}: {exc}")
    except (OSError, ValueError, RecursionError) as exc:
        result["errors"].append(str(exc))
    result["ok"] = not result["errors"]
    return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Verify a VAPT evidence archive offline")
    parser.add_argument("directory", help="Directory containing manifest.json")
    args = parser.parse_args()
    result = verify(args.directory)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["ok"] else 1)
