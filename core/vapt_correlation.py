"""Deterministic evidence identities and conservative cross-engine navigation.

Groups mean "observed at the same explicit endpoint/service", NOT "same flaw"
OR "independently confirmed". Never merge findings, change scores/confidence,
copy triage decisions, resolve DNS, or infer a location from prose/CWE alone.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import defaultdict
from urllib.parse import urlsplit, urlunsplit


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":"), default=str).encode()).hexdigest()


def canonical_location(value):
    """Conservative URL identity: retain path case, query order and encoding.

    Credentials, fragments and invalid/non-http URLs are not correlation keys.
    A trailing-dot/IDNA hostname and explicit default port can be normalized;
    hostnames are NEVER equated to an IP or another hostname via DNS.
    """
    if not isinstance(value, str) or any(c.isspace() for c in value):
        return ""
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https", "tcp") or not parsed.hostname:
            return ""
        if parsed.username or parsed.password or parsed.fragment:
            return ""
        host = parsed.hostname.rstrip(".").lower()
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            host = host.encode("idna").decode("ascii")
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            return ""
        if ":" in host:
            host = f"[{host}]"
        if parsed.scheme == "tcp":
            if not port or parsed.path or parsed.query:
                return ""
        elif port == (443 if parsed.scheme == "https" else 80):
            port = None
        authority = f"{host}:{port}" if port else host
        path = parsed.path or ("" if parsed.scheme == "tcp" else "/")
        return urlunsplit((parsed.scheme, authority, path, parsed.query, ""))
    except (ValueError, UnicodeError):
        return ""


def annotate_evidence(findings, target):
    """Stamp reproducible evidence IDs; return non-destructive related groups.

    Identity includes target, engine, rule, explicit location, and evidence
    content. It excludes severity/triage/time so analyst edits do not change it.
    Hashes identify observations, not authentic provenance or an author signature.
    """
    groups = defaultdict(list)
    for finding in findings:
        location = canonical_location(finding.get("location"))
        engine = str(finding.get("engine") or "native")
        finding["evidence_id"] = "ev-" + digest({
            "target": canonical_location(target) or str(target),
            "engine": engine, "rule": finding.get("id", ""),
            "location": location or str(finding.get("location") or ""),
            "title": finding.get("title", ""), "matcher_name": finding.get("matcher_name", ""),
            "evidence": finding.get("evidence", ""),
        })
        # Always clear stale annotations when reprocessing an imported report.
        finding.pop("correlation_id", None)
        if location:
            groups[location].append(finding)
    related = []
    for location, members in sorted(groups.items()):
        engines = sorted({str(f.get("engine") or "native") for f in members})
        if len(engines) < 2:
            continue
        group_id = "rel-" + digest(location)
        for finding in members:
            finding["correlation_id"] = group_id
        related.append({
            "id": group_id, "location": location,
            "kind": "same_service" if location.startswith("tcp:") else "same_endpoint",
            "engines": engines,
            "evidence_ids": sorted({f["evidence_id"] for f in members}),
            "interpretation": "Related observations only; not proof of the same vulnerability or independent confirmation.",
        })
    return related
