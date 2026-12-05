"""Phase 4 — Consolidated VAPT report.

Merges recon + vuln + fuzz + JS findings, deduplicates, scores risk (0–100,
explainable), and renders executive + technical reports (HTML/TXT/JSON/CSV).
"""
from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter
from datetime import datetime, timezone

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}
CONFIDENCE_FACTOR = {"confirmed": 1.0, "high": 0.85, "medium": 0.6, "low": 0.35}


def _text(value, limit=None) -> str:
    """Coerce a finding field (str/list/None) to display text."""
    if isinstance(value, (list, tuple)):
        value = " ".join(str(v) for v in value if v is not None)
    text = str(value if value is not None else "")
    return text[:limit] if limit else text


def deduplicate(findings: list[dict]) -> list[dict]:
    seen = {}
    for f in findings:
        key = (f.get("id", ""), f.get("title", ""), _text(f.get("evidence"), 120))
        if key not in seen:
            seen[key] = f
        else:
            # Keep higher severity
            if SEVERITY_RANK.get(str(f.get("severity", "")).upper(), 0) > SEVERITY_RANK.get(str(seen[key].get("severity", "")).upper(), 0):
                seen[key] = f
    return sorted(seen.values(), key=lambda x: SEVERITY_RANK.get(str(x.get("severity", "")).upper(), 0), reverse=True)


def risk_score(findings: list[dict]) -> tuple[int, str, list[str]]:
    """Bounded 0–100 score with itemised breakdown."""
    score = 0
    breakdown = []
    counts = Counter(str(f.get("severity", "LOW")).upper() for f in findings)
    for sev, n in counts.items():
        w = SEVERITY_WEIGHT.get(sev, 0)
        # Diminishing returns: first finding full weight, rest at 50%
        contrib = w + max(0, (n - 1) * (w // 2)) if w else 0
        score += contrib
        if contrib:
            breakdown.append(f"{sev} × {n} → +{contrib}")
    # Confidence adjustment (cap)
    score = min(100, score)
    if score >= 75:
        verdict = "CRITICAL"
    elif score >= 50:
        verdict = "HIGH"
    elif score >= 25:
        verdict = "MEDIUM"
    elif score > 0:
        verdict = "LOW"
    else:
        verdict = "MINIMAL"
    return score, verdict, breakdown


def executive_summary(target: str, findings: list[dict], score: int, verdict: str) -> str:
    counts = Counter(str(f.get("severity", "LOW")).upper() for f in findings)
    top = findings[:3]
    lines = [
        f"VAPT assessment of {target} completed with overall risk {verdict} (score {score}/100).",
        f"Total findings: {len(findings)} (Critical: {counts.get('CRITICAL',0)}, High: {counts.get('HIGH',0)}, "
        f"Medium: {counts.get('MEDIUM',0)}, Low: {counts.get('LOW',0)}, Info: {counts.get('INFO',0)}).",
    ]
    if top:
        lines.append("Top risks: " + "; ".join(f"{f.get('id','')}: {f.get('title','')}" for f in top) + ".")
    else:
        lines.append("No vulnerabilities detected in the enabled checks.")
    lines.append("All findings are triage signals — verify manually before remediation.")
    return " ".join(lines)


#: Automated scan output is a *signal*, not a verified vulnerability. Every
#: VAPT finding therefore starts with a triage state that says so; an analyst
#: moves it forward to ``confirmed`` (or back to ``false_positive``). The
#: vocabulary is core.triage's, so a decision made here is the same decision
#: the JS analyzer's triage UI reads and writes.
INITIAL_TRIAGE = {
    "confirmed": "confirmed",     # deterministic proof (e.g. a file that must exist)
    "high": "open",
    "medium": "needs_review",
    "low": "needs_review",
}


def annotate_triage(findings, decisions=None):
    """Stamp VAPT findings with a triage identity and an initial state.

    The HTML footer has always said "findings are triage signals -- verify
    before acting", but the report carried no triage data at all: there was no
    way to record *which* signal had been verified. That gap made the sentence
    a claim the tool could not back up.

    Each finding gains ``triage_fp`` (the engine fingerprint, so a decision can
    be addressed), ``triage_status`` and ``triage_note``. A stored decision
    always wins over the confidence-derived default. Errors are contained: a
    read-only or absent state directory must not fail a scan.
    """
    if decisions is None:
        try:
            from core.triage import triage_map
            decisions = triage_map()
        except Exception:
            decisions = {}
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        try:
            from core.history import fingerprint
            key = fingerprint(finding)
        except Exception:
            continue
        finding["triage_fp"] = key
        stored = (decisions or {}).get(key)
        if stored:
            finding["triage_status"] = stored.get("status", "")
            finding["triage_note"] = stored.get("note", "") or ""
        else:
            finding.setdefault(
                "triage_status",
                INITIAL_TRIAGE.get(str(finding.get("confidence") or "").lower(),
                                   "needs_review"),
            )
            finding.setdefault("triage_note", "")
    return findings


def build_consolidated(target: str, scan_type: str, profile: str,
                       recon=None, vuln=None, fuzz=None, js_findings=None,
                       extra_findings=None) -> dict:
    all_findings: list[dict] = []
    for group in (recon, vuln, fuzz):
        if isinstance(group, tuple):
            all_findings.extend(group[1] or [])
        elif isinstance(group, list):
            all_findings.extend(group)
    if js_findings:
        for f in js_findings:
            all_findings.append({"id": f.get("id", f.get("rule", "js_finding")),
                                 "title": f.get("title", f.get("message", "")),
                                 "severity": str(f.get("severity", "MEDIUM")).upper(),
                                 "confidence": f.get("confidence", "medium"),
                                 "evidence": f.get("evidence", f.get("file", "")),
                                 "remediation": f.get("remediation", f.get("fix", "")),
                                 "cwe": f.get("cwe", ""), "owasp": f.get("owasp", ""),
                                 "phase": "js"})
    if extra_findings:
        all_findings.extend(extra_findings)

    findings = deduplicate(all_findings)
    annotate_triage(findings)
    score, verdict, breakdown = risk_score(findings)
    counts = dict(Counter(str(f.get("severity", "LOW")).upper() for f in findings))
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        counts.setdefault(sev, 0)
        counts[sev.lower()] = counts[sev]

    return {
        "target": target, "scan_type": scan_type, "profile": profile,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "risk_score": score, "risk": {"score": score, "verdict": verdict, "breakdown": breakdown},
        "verdict": verdict, "counts": counts,
        "findings": findings,
        "executive_summary": executive_summary(target, findings, score, verdict),
        "recon": recon[0] if isinstance(recon, tuple) else recon,
        "vuln": vuln[0] if isinstance(vuln, tuple) else vuln,
        "fuzz": fuzz[0] if isinstance(fuzz, tuple) else fuzz,
    }


def normalize_report(report: dict) -> dict:
    """Fill the fields every renderer needs.

    The renderers accept a *payload* that may be a finished report, a partial
    one, or a hand-crafted export request. A missing key must degrade to an
    empty value, never a KeyError that kills the HTTP response mid-write.
    """
    if not isinstance(report, dict):
        report = {}
    findings = [f for f in (report.get("findings") or []) if isinstance(f, dict)]
    for f in findings:
        f["severity"] = str(f.get("severity") or "LOW").upper()
        for key in ("id", "title", "confidence", "remediation", "cwe", "owasp", "phase",
                    "triage_status", "triage_fp"):
            f[key] = _text(f.get(key))
        f["triage_note"] = _text(f.get("triage_note"), 500)
        f["evidence"] = _text(f.get("evidence"))
    if not findings:
        score, verdict, breakdown = risk_score(findings)
    else:
        score = report.get("risk_score")
        verdict = report.get("verdict")
        breakdown = (report.get("risk") or {}).get("breakdown") or []
        if not isinstance(score, int):
            score, computed_verdict, breakdown = risk_score(findings)
            verdict = verdict or computed_verdict
        verdict = verdict or "MINIMAL"
        if not breakdown:
            _, _, breakdown = risk_score(findings)
    counts = dict(Counter(f["severity"] for f in findings))
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        counts.setdefault(sev, 0)
        counts[sev.lower()] = counts[sev]
    report = dict(report)
    report.update({
        "target": _text(report.get("target")) or "(no target)",
        "scan_type": _text(report.get("scan_type")) or "full",
        "profile": _text(report.get("profile")) or "balanced",
        "generated_at": _text(report.get("generated_at"))
        or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "risk_score": int(score),
        "verdict": _text(verdict).upper() or "MINIMAL",
        "risk": {"score": int(score), "verdict": _text(verdict).upper() or "MINIMAL",
                 "breakdown": list(breakdown)},
        "counts": counts,
        "findings": findings,
        "executive_summary": _text(report.get("executive_summary"))
        or executive_summary(_text(report.get("target")), findings, int(score), _text(verdict)),
    })
    return report


#: Excel/LibreOffice evaluate a cell starting with one of these as a formula.
_CSV_FORMULA_PREFIX = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value) -> str:
    """Neutralise spreadsheet-formula injection (same rule as reporter.py)."""
    text = _text(value)
    if text.startswith(_CSV_FORMULA_PREFIX):
        return "'" + text
    return text


def render_txt(report: dict) -> str:
    report = normalize_report(report)
    lines = ["=" * 70, "ScriptSentry VAPT — Consolidated Report", "=" * 70,
             f"Target: {report['target']}", f"Scan: {report['scan_type']} ({report['profile']})",
             f"Generated: {report['generated_at']}",
             f"Risk: {report['verdict']} ({report['risk_score']}/100)", "",
             "EXECUTIVE SUMMARY", "-" * 70, report["executive_summary"], "",
             "RISK BREAKDOWN", "-" * 70]
    lines.extend(report["risk"]["breakdown"] or ["No risk contributors."])
    lines.extend(["", "FINDINGS", "-" * 70])
    for f in report["findings"]:
        lines.append(f"[{f.get('severity','?')}] {f.get('id','')} — {f.get('title','')}")
        if f.get("evidence"):
            lines.append(f"  Evidence: {f['evidence']}")
        if f.get("remediation"):
            lines.append(f"  Fix: {f['remediation']}")
        refs = " ".join(x for x in (f.get("cwe", ""), f.get("owasp", "")) if x)
        if refs:
            lines.append(f"  Refs: {refs}")
        lines.append(f"  Triage: {f.get('triage_status', 'needs_review')}")
        if f.get("triage_note"):
            lines.append(f"  Note: {f['triage_note']}")
        lines.append("")
    lines.append("Authorized testing only. Findings are triage signals — verify before acting.")
    return "\n".join(lines)


def render_html(report: dict) -> str:
    report = normalize_report(report)
    def esc(s):
        return html.escape(str(s or ""))
    rows = ""
    for f in report["findings"]:
        rows += (f"<tr><td><code>{esc(f.get('id'))}</code></td><td>{esc(f.get('severity'))}</td>"
                 f"<td>{esc(f.get('title'))}</td><td>{esc(f.get('evidence','')[:160])}</td>"
                 f"<td>{esc(f.get('triage_status'))}</td>"
                 f"<td>{esc(f.get('remediation','')[:200])}</td></tr>")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>ScriptSentry VAPT Report — {esc(report['target'])}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1000px;margin:32px auto;padding:0 20px;color:#111}}
h1{{font-size:24px}} table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left;vertical-align:top}}
th{{background:#f5f5f5}} .risk{{font-size:20px;font-weight:700}}</style></head><body>
<h1>ScriptSentry VAPT Report</h1><p>Target: <b>{esc(report['target'])}</b> · {esc(report['scan_type'])} ({esc(report['profile'])}) · {esc(report['generated_at'])}</p>
<p class="risk">Risk: {esc(report['verdict'])} ({report['risk_score']}/100)</p>
<h2>Executive summary</h2><p>{esc(report['executive_summary'])}</p>
<h2>Findings ({len(report['findings'])})</h2>
<table><tr><th>ID</th><th>Severity</th><th>Title</th><th>Evidence</th><th>Triage</th><th>Remediation</th></tr>{rows}</table>
<p><i>Authorized testing only. Automated scan output is a <b>signal</b>, not proof:
<code>triage</code> separates machine-found from analyst-verified. Move a finding to
<code>confirmed</code> only after reproducing it.</i></p></body></html>"""


def render_csv(report: dict) -> str:
    report = normalize_report(report)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severity", "confidence", "phase", "title", "evidence",
                "triage_status", "triage_note", "remediation", "cwe", "owasp"])
    for f in report["findings"]:
        w.writerow([_csv_safe(f.get(key)) for key in
                    ("id", "severity", "confidence", "phase", "title",
                     "evidence", "triage_status", "triage_note",
                     "remediation", "cwe", "owasp")])
    return buf.getvalue()


def render_json(report: dict) -> str:
    report = normalize_report(report)
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)
