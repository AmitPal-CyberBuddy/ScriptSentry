import html
import json
import os
from datetime import datetime, timezone
from urllib.parse import urlparse

from core.js_parser import parser_status
from core.analysis_model import coerce_line, deduplicate_findings, split_findings
from core.risk_model import file_risk, overall_risk, top_priorities
from core.script_intel import build_script_intel, data_exfiltration_candidates
from core.version import ENGINE_NAME, RELEASE_STATUS, SARIF_TOOL_VERSION, __version__ as ENGINE_VERSION, is_dev_build


def _basename_safe(value):
    try:
        return os.path.basename(str(value).rstrip("/")) or str(value)
    except Exception:
        return str(value)


def safe_text(val):
    if val is None:
        return ""
    if isinstance(val, dict):
        return safe_text(val.get("value", val.get("signal", "")))
    return html.unescape(str(val))


def _value_of(item):
    if isinstance(item, dict):
        return str(item.get("value", item.get("signal", "")))
    return str(item)


def is_real_crypto_key(k):
    val = _value_of(k).strip('"').strip("'")

    if len(set(val)) < 8:
        return False

    junk = [
        "aria", "router", "component", "label", "data-", "index", "name",
        "button", "form", "icon", "style", "class"
    ]
    if any(j in val.lower() for j in junk):
        return False

    return (
        "EncryptionKey" in k
        or any(c in val for c in ["~", "<", ">", "$", "%", "&", "+", ";", "_"])
        or (len(val) > 14 and not val.isalpha())
    )


def clean_html(val):
    """Decode HTML entities safely for report output."""
    if not val:
        return ""
    return html.unescape(str(val))


def _risk_score(data):
    score = 0
    findings = []

    if data.get("credible_secrets"):
        score += 3
        findings.append("HIGH: Hardcoded secret candidate requires verification")
    if data.get("keys") and data.get("ivs"):
        score += 4
        findings.append("CRITICAL: Hardcoded key/IV pair detected")
    elif data.get("keys"):
        score += 3
        findings.append("HIGH: Static crypto key material detected")
    elif data.get("ivs"):
        score += 2
        findings.append("MEDIUM: Static IV/nonce material detected")
    if data.get("storage"):
        score += 2
        findings.append("HIGH: Sensitive storage usage detected")
    if data.get("dom_risks"):
        score += 2
        findings.append("HIGH: DOM injection / XSS pattern detected")
    if data.get("crypto_flows") or data.get("real_crypto_detected") or data.get("crypto"):
        score += 2
        findings.append("MEDIUM: Crypto implementation detected")
    if data.get("api_calls") or data.get("endpoints"):
        score += 1
        findings.append("MEDIUM: API request flow detected")
    if data.get("hardcoded_configs"):
        score += 1
        findings.append("LOW: Hardcoded configuration detected")
    if data.get("decoded_strings"):
        score += 1
        findings.append("LOW: Decoded/obfuscated values detected")
    if data.get("suspicious_calls"):
        score += 1
        findings.append("LOW: Suspicious runtime or obfuscation pattern detected")
    if data.get("obfuscation_analysis", {}).get("evidence"):
        score += 1
        findings.append("LOW: Obfuscation evidence detected")

    if score >= 9:
        label = "CRITICAL"
    elif score >= 5:
        label = "HIGH"
    elif score >= 2:
        label = "MEDIUM"
    else:
        label = "LOW"

    return score, label, findings


def score_risk(data):
    return _risk_score(data)


def _crypto_flow_text(flows):
    out = []
    for f in flows or []:
        if isinstance(f, dict):
            out.append(str(f.get("signal", "")))
        else:
            out.append(str(f))
    return out


def _flow_summary_text(items):
    """Render the structured flow summary as readable strings.

    ``flow_analyzer`` returns ``[{stage, description}]`` records; reports and the
    dashboard need a one-line form.  Plain strings are passed through so older
    payloads and hand-built fixtures still work.
    """
    out = []
    for item in items or []:
        if isinstance(item, dict):
            stage = safe_text(item.get("stage", "")).strip()
            description = safe_text(item.get("description", "")).strip()
            text = f"{stage} ({description})" if stage and description else (stage or description)
        else:
            text = safe_text(item).strip()
        if text:
            out.append(text)
    return out


def _normalize_data(file_name, data):
    """Return a copy of a scan result normalized for report-friendly rendering."""
    return {
        "name": file_name,
        "score": data.get("score", 0),
        "confidence": data.get("confidence", ""),
        "real_crypto_detected": bool(data.get("real_crypto_detected")),
        "file_size": data.get("file_size", 0),
        "line_count": data.get("line_count", 0),
        "source_map": data.get("source_map", {}),
        "analysis_warnings": data.get("analysis_warnings", []),
        "analyzer_errors": data.get("analyzer_errors", []),
        "secrets": data.get("secrets", []),
        "credible_secrets": data.get("credible_secrets", data.get("secrets", [])),
        "keys": data.get("keys", []),
        "ivs": data.get("ivs", []),
        "crypto": data.get("crypto", []),
        "crypto_flows": data.get("crypto_flows", []),
        "endpoints": data.get("endpoints", []),
        "api_calls": data.get("api_calls", []),
        "headers": data.get("headers", []),
        "storage": data.get("storage", []),
        "hardcoded_configs": data.get("hardcoded_configs", []),
        "decoded_strings": data.get("decoded_strings", []),
        "suspicious_calls": data.get("suspicious_calls", []),
        "dom_risks": data.get("dom_risks", []),
        "auth_summary": data.get("auth_summary", []),
        "api_inventory": data.get("api_inventory", []),
        "storage_analysis": data.get("storage_analysis", []),
        "config_summary": data.get("config_summary", []),
        "technology_stack": data.get("technology_stack", []),
        "data_flow_summary": _flow_summary_text(data.get("data_flow_summary", [])),
        "obfuscation_analysis": data.get("obfuscation_analysis", {}),
        "secret_analysis": data.get("secret_analysis", []),
        "risk_signals": data.get("risk_signals", []),
        "dependency_scan": data.get("dependency_scan", []),
        "ast_analysis": data.get("ast_analysis", {}),
        "transport": data.get("transport", []),
        "request_methods": data.get("request_methods", []),
        "notable_features": data.get("notable_features", []),
        "dataflows": data.get("dataflows", []),
        "attack_surface": data.get("attack_surface", {}),
        "framework_findings": data.get("framework_findings", []),
        "findings": data.get("findings", []),
        "finding_statuses": data.get("finding_statuses", {}),
    }


def _collect_signals(file_name, data):
    """Collect structured, deduplicated risk signals + remediation across files."""
    signals = []
    seen = set()
    for signal in data.get("risk_signals", []) or []:
        key = (signal.get("id", ""), signal.get("severity", ""), signal.get("title", ""))
        if key in seen or key[0] == "notable_features":
            continue
        seen.add(key)
        signals.append({**signal, "file": file_name})
    # Keep the scanner-level signals, which are the primary source of truth.
    return signals


def _dedupe_signals(signals):
    out = []
    seen = set()
    for s in signals or []:
        key = (
            s.get("id"),
            s.get("line", 0),
            s.get("title", ""),
            str(s.get("file", "")),
            str(s.get("evidence", ""))[:80],
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def build_report_model(results, ai_summary=None, metadata=None, triage=None):
    """Build a normalized, structured report model used by TXT, HTML and GUI."""
    files = []
    all_signals = []
    all_dependencies = []
    all_endpoints = []
    all_methods = set()
    all_transport = set()
    all_flows = []
    all_findings = []
    runtime_evidence = results.get("__runtime_evidence__") or {}
    runtime_findings = results.get("__runtime_findings__") or []
    scan_summary = results.get("__scan_summary__") or {}
    # Local artifact path -> origin URL. A URL scan keeps its bundles in a
    # temporary workspace that is deleted when the scan ends, so findings
    # must carry the URL they came from, not that path.
    url_by_path = dict(scan_summary.get("path_to_url") or {})
    page_url = runtime_evidence.get("url") or (metadata or {}).get("source", "")
    if page_url and not str(page_url).startswith(("http://", "https://")):
        page_url = ""
    script_inventory = build_script_intel(results, runtime_evidence, page_url)
    exfil_candidates = data_exfiltration_candidates(results, runtime_evidence, page_url)
    all_attack_surface = {
        "endpoints": [], "websockets": [], "sse": [], "graphql": [],
        "hash_routes": [],
        "parameters": [], "domains": [], "headers": [], "body_fields": [],
        "auth_hints": [], "internal_endpoints": [],
    }
    worst_file_score = 0
    total_count = 0

    for file_name, data in results.items():
        if str(file_name).startswith("__"):
            continue
        norm = _normalize_data(file_name, data)
        # Prefer the URL the script was downloaded from; fall back to the
        # URL recorded on the document, then to the local artifact path.
        norm["origin"] = (url_by_path.get(file_name)
                          or str(data.get("url") or "")
                          or ("" if str(file_name).startswith("runtime://") else file_name))
        # Keep the structured taint/framework/risk findings for exports and let the
        # human-readable `findings` list carry the coarse risk strings for TXT/HTML.
        norm["rich_findings"] = [f for f in norm.get("findings", []) if isinstance(f, dict)]
        # Per-file chips use the same evidence-weighted 0-100 model as the
        # overall score, so a file can no longer show "CRITICAL (13)" next to
        # an overall "HIGH (58)" from two incompatible scoring systems.
        file_risk_model = file_risk(norm)
        norm["score"] = file_risk_model["score"]
        norm["risk"] = file_risk_model["label"]
        _, _, findings = score_risk(norm)  # human-readable strings only
        norm["findings"] = findings
        intel_match = next((entry for entry in script_inventory if entry.get("path") == file_name or entry.get("name") == _basename_safe(file_name)), {})
        norm["script_intel"] = intel_match
        files.append(norm)
        worst_file_score = max(worst_file_score, file_risk_model["score"])
        flow_or_fw_ids = {f.get("id") for f in norm.get("dataflows", [])} | {f.get("id") for f in norm.get("framework_findings", [])}
        all_signals.extend(
            sig for sig in (_collect_signals(file_name, data) or []) if sig.get("id") not in flow_or_fw_ids
        )
        all_dependencies.extend(norm.get("dependency_scan", []) or [])
        all_endpoints.extend(norm.get("endpoints", []) or [])
        all_methods.update(norm.get("request_methods", []) or [])
        all_transport.update(norm.get("transport", []) or [])
        total_count += len(findings)
        for flow in norm.get("dataflows", []) or []:
            all_flows.append({**flow, "file": file_name, "origin": norm["origin"]})
            all_signals.append({
                "id": flow.get("id", "dataflow"), "severity": flow.get("severity", "HIGH"),
                "title": flow.get("type", flow.get("id", "Source-to-sink flow")),
                "evidence": flow.get("evidence") or flow.get("sink", ""), "file": file_name,
                "status": flow.get("status", "potential"), "confidence": flow.get("confidence", "medium"),
            })
        for fw in norm.get("framework_findings", []) or []:
            all_signals.append({
                "id": fw.get("id", "framework"), "severity": fw.get("severity", "MEDIUM"),
                "title": fw.get("type", fw.get("id", "Framework risk")),
                "evidence": fw.get("evidence") or fw.get("sink", ""), "file": file_name,
                "status": fw.get("status", "potential"), "confidence": fw.get("confidence", "medium"),
            })
        for f in norm.get("rich_findings", []) or []:
            if isinstance(f, dict):
                all_findings.append({
                    **f,
                    "file": f.get("file", file_name),
                    "origin": f.get("origin") or norm["origin"],
                })
        asrf = norm.get("attack_surface", {}) or {}
        for key in all_attack_surface:
            all_attack_surface[key].extend(asrf.get(key, []) or [])

    # Runtime evidence is global (not tied to one downloaded file). It enters
    # the same finding/signal pipelines so CSV/SARIF/TXT/HTML all see it.
    for runtime_finding in runtime_findings or []:
        if not isinstance(runtime_finding, dict):
            continue
        all_findings.append({**runtime_finding, "file": runtime_finding.get("file", runtime_evidence.get("url", ""))})
        all_signals.append({
            "id": runtime_finding.get("id", "runtime_finding"),
            "severity": runtime_finding.get("severity", "MEDIUM"),
            "title": runtime_finding.get("type", runtime_finding.get("id", "Runtime evidence")),
            "evidence": runtime_finding.get("evidence") or runtime_finding.get("sink", ""),
            "file": runtime_finding.get("file", runtime_evidence.get("url", "")),
            "status": runtime_finding.get("status", "needs_review"),
            "confidence": runtime_finding.get("confidence", "medium"),
            "evidence_type": runtime_finding.get("evidence_type", "runtime_browser"),
        })

    # Script-behavior exfiltration candidates are script-centric and therefore
    # live alongside the other unified findings.
    for candidate in exfil_candidates or []:
        if not isinstance(candidate, dict):
            continue
        all_findings.append(candidate)
        all_signals.append({
            "id": candidate.get("id", "data_exfiltration_candidate"),
            "severity": candidate.get("severity", "MEDIUM"),
            "title": candidate.get("type", candidate.get("id", "Data exfiltration candidate")),
            "evidence": candidate.get("evidence") or candidate.get("sink", ""),
            "file": candidate.get("file", ""),
            "status": candidate.get("status", "needs_review"),
            "confidence": candidate.get("confidence", "medium"),
            "evidence_type": candidate.get("evidence_type", "behavioral_correlation"),
        })

    # Aggregate category counts for a compact table.
    def count(attr):
        return sum(len(norm.get(attr, []) or []) for norm in files)

    categories = {
        "secrets": count("secrets"),
        "keys": count("keys"),
        "ivs": count("ivs"),
        "crypto_flows": count("crypto_flows"),
        "endpoints": count("endpoints"),
        "api_calls": count("api_calls"),
        "headers": count("headers"),
        "storage": count("storage"),
        "hardcoded_configs": count("hardcoded_configs"),
        "decoded_strings": count("decoded_strings"),
        "suspicious_calls": count("suspicious_calls"),
        "dom_risks": count("dom_risks"),
        "auth": count("auth_summary"),
        "api_inventory": count("api_inventory"),
        "storage_analysis": count("storage_analysis"),
        "tech": count("technology_stack"),
        "features": count("notable_features"),
    }

    # Explainable evidence-weighted risk (0-100) with contributors.
    risk = overall_risk(
        findings=all_findings + all_flows,
        script_inventory=script_inventory,
        runtime=runtime_evidence,
    )
    overall_label = risk["label"]
    overall_color = SEVERITY_COLORS[overall_label]
    priorities = top_priorities(all_findings + all_flows, script_inventory, limit=6)
    actionable_findings, observation_findings = split_findings(all_findings)
    all_signals = _dedupe_signals(all_signals)
    signal_severities = {}
    for signal in all_signals:
        severity = signal.get("severity", "INFO")
        signal_severities[severity] = signal_severities.get(severity, 0) + 1

    def _dedupe_flows(flows):
        out = []
        seen = set()
        for f in flows or []:
            key = (f.get("id"), f.get("line"), str(f.get("sink", "")))
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
        return out

    dedup_attack = {}
    for key, items in all_attack_surface.items():
        uniq = []
        seen = set()
        for item in items or []:
            if isinstance(item, dict):
                if key == "hash_routes":
                    # A route is the same route no matter which file/line
                    # mentions it; keep the first observation.
                    sig = (item.get("route") or "",)
                else:
                    sig = (item.get("url") or item.get("route") or item.get("operation") or item.get("type") or "", item.get("method") or "", item.get("line") or 0)
            else:
                sig = (str(item),)
            if sig in seen:
                continue
            seen.add(sig)
            uniq.append(item)
        dedup_attack[key] = uniq[:80]

    model = {
        "meta": {
            "generated_at": (metadata or {}).get("generated_at", ""),
            "engine": ENGINE_NAME,
            "engine_version": ENGINE_VERSION,
            "release_status": RELEASE_STATUS,
            "dev_build": is_dev_build(),
            "source": (metadata or {}).get("source", ""),
            "mode": (metadata or {}).get("mode", "code"),
            "scan_summary": scan_summary,
        },
        "summary": {
            "total_files": len(files),
            "total_score": risk["score"],
            # Legacy aggregate kept for API compatibility: the worst single
            # file, using the same 0-100 evidence-weighted per-file model.
            "signal_score": worst_file_score,
            "risk_label": overall_label,
            "risk_color": overall_color,
            "risk_contributors": risk["contributors"],
            "risk_counts": risk["counts"],
            "priorities": priorities,
            "actionable_findings": actionable_findings,
            "observations": observation_findings,
            "max_file_score": worst_file_score,
            "total_findings": risk["counts"]["findings"],
            "total_observations": risk["counts"]["observations"],
            "categories": categories,
            "methods": sorted(all_methods),
            "transport": sorted(all_transport),
            "signal_counts": signal_severities,
            "signals": [s for s in all_signals if s.get("id") != "notable_features"],
            "findings": deduplicate_findings(all_findings)[:120],
            "dataflows": _dedupe_flows(all_flows)[:80],
        },
        "files": files,
        "all_dependencies": list(dict.fromkeys([(d.get("name") or d.get("source")) for d in all_dependencies if d.get("name") or d.get("source")]))[:40],
        "all_endpoints": list(dict.fromkeys([str(e) for e in all_endpoints]))[:60],
        "attack_surface": dedup_attack,
        "runtime": runtime_evidence,
        "runtime_findings": deduplicate_findings(runtime_findings),
        "script_inventory": script_inventory,
        "exfil_candidates": deduplicate_findings(exfil_candidates),
        "scan_summary": scan_summary,
        "ai_summary": ai_summary or {},
    }
    # Server-side triage decisions (core.triage), joined by the engine's
    # line-independent finding fingerprint: a decision follows a finding
    # across scans and line edits, into every export built from this model.
    if triage:
        from core.triage import annotate_findings
        for key in ("findings", "dataflows", "actionable_findings", "observations"):
            # split_findings/deduplicate build copies, so every findings-ish
            # list in the summary needs the stamp, not just "findings".
            annotate_findings(model["summary"].get(key) or [], triage)
    return model


# ============================================================
# Plain-language layer (managers / non-technical stakeholders)
# ============================================================

# One plain-terms entry per known finding id: what it means for a non-technical
# reader, and what the fix usually looks like. Written to be read aloud.
PLAIN_TERMS = {
    "dom_injection": {
        "plain": "Unsafe use of page content",
        "meaning": "The code inserts information taken from the page address or user input "
                   "directly into the page without cleaning it first. An attacker can craft a "
                   "link that makes the page run their own script in a visitor's browser "
                   "(a common attack called cross-site scripting).",
        "action": "Clean the value before it is inserted into the page, or use a safer "
                  "rendering method. The security team should verify the listed lines.",
    },
    "dom_injection_document_write": {
        "plain": "Unsafe use of page content",
        "meaning": "The code writes information taken from the page address or user input "
                   "straight into the document. A crafted link can make a visitor's browser "
                   "run attacker-controlled script (cross-site scripting).",
        "action": "Avoid writing raw input into the document; render cleaned values only.",
    },
    "hardcoded_secret": {
        "plain": "A password or key written into the code",
        "meaning": "A credential (password, API key or token) appears in plain text inside the "
                   "shipped code. Anyone who can view or download the code - including this "
                   "scan - can read it.",
        "action": "Move the credential to a secure configuration store and replace the "
                  "exposed one; assume it is compromised once it has shipped.",
    },
    "data_exfiltration_flow": {
        "plain": "Sensitive information is sent somewhere else",
        "meaning": "The code reads private information (login details, cookies, form input) "
                   "and sends it to an external destination. If that destination is not "
                   "yours or not expected, this is how data leaks happen.",
        "action": "Confirm the destination is legitimate and intended; remove or gate the "
                  "transfer if it is not.",
    },
    "data_exfiltration_candidate": {
        "plain": "Possible data sending",
        "meaning": "The code both reads private information and contacts external services. "
                   "This is only a pattern match - it may be perfectly normal - but the "
                   "combination is worth checking.",
        "action": "Have the security team confirm where the data actually goes.",
    },
    "open_redirect": {
        "plain": "Open door to another website",
        "meaning": "The code sends visitors to whatever address is in the link, without "
                   "checking it. Attackers use this to wrap phishing pages in your site's "
                   "trusted name.",
        "action": "Only allow redirects to a list of approved addresses.",
    },
    "dangerous_dynamic_code": {
        "plain": "Code that builds and runs new code",
        "meaning": "The code constructs program instructions from text at run time. If any "
                   "part of that text comes from outside, an attacker may be able to run "
                   "their own instructions.",
        "action": "Remove the dynamic execution, or make sure its input can never be "
                  "influenced from outside.",
    },
    "exposed_key_iv_pair": {
        "plain": "Encryption recipe written into the code",
        "meaning": "Both the encryption key and its starting value are in the shipped code. "
                   "Encryption with a visible key protects nothing.",
        "action": "Move the key somewhere safe; treat data encrypted with it as exposed.",
    },
    "static_crypto_key": {
        "plain": "Encryption key written into the code",
        "meaning": "A fixed encryption key is embedded in the code where anyone reading it "
                   "can copy it.",
        "action": "Move the key to a secure store and rotate it.",
    },
    "sensitive_storage": {
        "plain": "Private data stored in the browser",
        "meaning": "The code stores sensitive-looking information in the browser's storage. "
                   "Anything stored there can be read by other scripts on the page.",
        "action": "Store only what is necessary, and prefer server-side sessions.",
    },
    "unsafe_runtime": {
        "plain": "Risky run-time behaviour",
        "meaning": "The code uses mechanisms that build or run instructions dynamically - "
                   "legitimate in some cases, dangerous if the input is ever influenced by "
                   "an outsider.",
        "action": "Security team: check whether outside input can reach these calls.",
    },
}

# CWE mapping for the finding ids above (single source for SARIF exports and
# the generated rule reference). Mappings are the standard, defensible ones;
# inventory-only observations (api_surface, obfuscation, client_side_crypto)
# are deliberately unmapped -- a forced CWE would be noise, not information.
CWE_MAP = {
    "dom_injection": 79,
    "dom_injection_document_write": 79,
    "dom_xss": 79,
    "jquery_dom_manipulation": 79,
    "hardcoded_secret": 798,
    "secret": 798,
    "data_exfiltration_flow": 200,
    "data_exfiltration_candidate": 200,
    "open_redirect": 601,
    "dangerous_dynamic_code": 95,
    "unsafe_runtime": 95,
    "vulnerable_dependency": 1104,
    "exposed_key_iv_pair": 321,
    "static_crypto_key": 321,
    "insecure_postmessage": 359,
    "prototype_pollution": 1321,
    "sensitive_storage": 922,
}

# Hosted rule reference anchor (tools/build_rules_page.py generates the page;
# SARIF rules link straight to their per-rule section).
RULES_PAGE = "https://amitpal-cyberbuddy.github.io/ScriptSentry/rules/"


_PLAIN_PREFIXES = {
    "vulnerable_dependency": {
        "plain": "A known-vulnerable library",
        "meaning": "The bundle includes a library version with publicly known security "
                   "problems. The problems are documented, which also means attackers know "
                   "them.",
        "action": "Update the library to a fixed version.",
    },
    "dom_xss": None,  # filled after PLAIN_TERMS is complete
    "secret": None,
}

_VERDICT_SENTENCES = {
    "CRITICAL": "Critical risk - serious, evidenced problems were found. Treat fixing them "
                "as a priority before this code is relied on.",
    "HIGH": "High risk - real problems were found that should be fixed before this code "
            "ships or is trusted further.",
    "MEDIUM": "Medium risk - several things need a closer look. Nothing is proven broken, "
              "but the warning signs should not be ignored.",
    "LOW": "Low risk - no serious issues were found. Only minor observations remain.",
    "INFO": "No significant risk identified - only informational notes.",
}
_PLAIN_PREFIXES["dom_xss"] = PLAIN_TERMS["dom_injection"]
_PLAIN_PREFIXES["secret"] = PLAIN_TERMS["hardcoded_secret"]


def _plain_entry_for(finding):
    """Plain-terms entry for one finding, or None when unknown."""
    fid = str(finding.get("id") or finding.get("type") or "")
    if fid in PLAIN_TERMS:
        return PLAIN_TERMS[fid]
    prefix = fid.split(":", 1)[0]
    return _PLAIN_PREFIXES.get(prefix)


def executive_summary(model, results=None):
    """A report layer a non-technical reader can act on.

    The detailed sections stay as they are (evidence, file:line, remediation)
    for the security team; this layer answers, in plain sentences, the three
    questions a manager asks: *what is the result*, *what does it mean* and
    *what happens next*. Deterministic - never dependent on the optional AI
    summary - and honest about what was and was not checked.
    """
    summary = model.get("summary") or {}
    # The text/HTML model calls it total_score; the dashboard payload calls it
    # overall_score. Accept either.
    score = summary.get("total_score", summary.get("overall_score", 0))
    label = str(summary.get("risk_label") or "INFO")
    findings = list(summary.get("actionable_findings") or [])
    observations = list(summary.get("observations") or [])
    priorities = list(summary.get("priorities") or [])

    plain_findings = []
    seen_kinds = set()
    for finding in findings:
        fid = str(finding.get("id") or finding.get("type") or "")
        if fid in seen_kinds:
            continue
        seen_kinds.add(fid)
        entry = _plain_entry_for(finding) or {
            "plain": str(finding.get("type") or fid or "Finding"),
            "meaning": "The security team should review the details of this finding; "
                       "a plain-language description is not yet available for this type.",
            "action": "See the detailed findings section.",
        }
        location = ""
        if finding.get("file"):
            location = str(finding.get("file"))
            if finding.get("line"):
                location += f" (line {finding.get('line')})"
        triage_note = ""
        triage_label = ""
        if finding.get("triage_status"):
            triage_label = str(finding["triage_status"]).replace("_", " ")
            triage_note = str(finding.get("triage_note") or "")
        plain_findings.append({
            "finding_id": fid,
            "title": entry["plain"],
            "severity": str(finding.get("severity") or "MEDIUM").upper(),
            "meaning": entry["meaning"],
            "action": entry["action"],
            "where": location,
            "triage": triage_label,
            "triage_note": triage_note,
            # The technical anchor for the security team.
            "for_security_team": {
                "id": fid,
                "type": finding.get("type") or fid,
                "file": finding.get("file", ""),
                "line": finding.get("line", 0),
                "severity": finding.get("severity", ""),
                "confidence": finding.get("confidence", ""),
                "status": finding.get("status", ""),
                "evidence_type": finding.get("evidence_type", ""),
            },
        })
        if len(plain_findings) >= 5:
            break

    # What was checked, in words a reader can retell.
    reliability = dict(scan_reliability(model, results))
    checks = []
    files_total = int(summary.get("total_files") or 0)
    if files_total:
        checks.append(f"{files_total} JavaScript file(s) shipped by the target were analyzed "
                      "on this machine - nothing was uploaded anywhere.")
    coverage = reliability.get("Coverage", "")
    if "of" in str(coverage):
        checks.append(f"Coverage: {coverage}.")
    engine = reliability.get("Analysis engine", "")
    if engine:
        checks.append(f"How: {engine}.")
    runtime = reliability.get("Runtime verification", "")
    if runtime:
        checks.append(f"Behaviour check in a real browser: {runtime}.")
    if not checks:
        checks.append("The target was analyzed locally; see the reliability section for scope.")

    if findings or observations:
        counts_in_words = (
            f"{len(findings)} issue(s) needing attention and {len(observations)} background "
            f"observation(s) across {files_total} file(s), rated {label} "
            f"({score}/100)."
        )
    else:
        counts_in_words = (
            f"No issues were found across {files_total} file(s). Rated {label} "
            f"({score}/100)."
        )

    return {
        "verdict_label": label,
        "verdict": _VERDICT_SENTENCES.get(label, _VERDICT_SENTENCES["INFO"]),
        "counts_in_words": counts_in_words,
        "what_was_checked": checks,
        "findings_in_plain_terms": plain_findings,
        "what_to_do_first": list(dict.fromkeys(
            p.get("type", "") for p in priorities[:6] if p.get("type")))[:3],
        "notes": [
            "This is an automated static review: it reports what the code makes possible, "
            "not proof that an attack succeeded. The security team should verify each item "
            "before acting on it.",
            "Only scan applications you own or are explicitly authorized to test.",
        ],
    }


def scan_reliability(model, results=None):
    """How much of the target we actually saw, and how much to trust it.

    A report that lists findings without saying what was *not* analyzed invites
    over-trust. Every export therefore carries the same block: coverage
    (scanned / discovered / skipped and why), which analysis engine ran, and
    the confidence mix of the findings.
    """
    summary = (model or {}).get("scan_summary") or {}
    files = (model or {}).get("files") or []
    findings = ((model or {}).get("summary") or {}).get("findings") or []
    flows = ((model or {}).get("summary") or {}).get("dataflows") or []
    runtime = (model or {}).get("runtime") or {}

    parser = {}
    if results is not None:
        try:
            from core.js_parser import parser_status
            parser = parser_status() or {}
        except Exception:
            parser = {}
    if not parser:
        parser = ((model or {}).get("meta") or {}).get("ast_parser") or {}

    confidence_mix = {}
    for f in list(findings) + list(flows):
        if not isinstance(f, dict):
            continue
        key = str(f.get("confidence") or "low").lower()
        confidence_mix[key] = confidence_mix.get(key, 0) + 1

    discovered = int(summary.get("total_discovered") or len(files) or 0)
    scanned = int(summary.get("total_files") or len(files) or 0)
    skipped = int(summary.get("skipped_files") or 0)
    reasons = [str(r).replace("_", " ") for r in (summary.get("skipped_reasons") or [])]
    coverage_pct = round((scanned / discovered) * 100.0, 1) if discovered else 100.0

    rows = [("Coverage", f"{scanned} of {discovered} discovered script(s) analyzed ({coverage_pct:g}%)")]
    if skipped:
        rows.append(("Skipped", f"{skipped} asset(s)"
                     + (f" — {', '.join(reasons)}" if reasons else "")))
    if summary.get("capped"):
        rows.append(("File cap", f"reached the {summary.get('max_files', '?')}-file limit; "
                                 "further scripts were not analyzed"))
    if summary.get("max_depth"):
        rows.append(("Traversal", f"import depth limited to {summary.get('max_depth')}"))
    rows.append(("Analysis engine", "JavaScript AST" if parser.get("available")
                 else "line-based fallback (the optional JavaScript parser is not installed)"))
    status = str(runtime.get("status") or summary.get("runtime_status") or "not_run")
    rows.append(("Runtime verification", {
        "captured": "captured in a local headless browser",
        "disabled": "disabled by configuration",
        "missing_dependency": "unavailable (Playwright not installed)",
        "browser_failed": "attempted, failed (browser could not launch)",
        "error": "attempted, failed",
    }.get(status, "not run")))
    if confidence_mix:
        rows.append(("Confidence mix", ", ".join(
            f"{k} {v}" for k, v in sorted(confidence_mix.items(), key=lambda kv: -kv[1]))))
    rows.append(("Confirmed proof",
                 "none — no finding was proven by observing an unsafe effect"
                 if not confidence_mix.get("confirmed")
                 else f"{confidence_mix.get('confirmed')} finding(s) proven at runtime"))
    return rows


def _txt_section(title, items, limit=8):
    if not items:
        return []
    lines = [f"\n[{title}]"]
    for item in list(items)[:limit]:
        lines.append(f"  - {safe_text(item)}")
    return lines


def _txt_paragraphs(title, items, limit=4):
    if not items:
        return []
    lines = [f"\n[{title}]"]
    for item in list(items)[:limit]:
        if isinstance(item, dict):
            item = item.get("title") or item.get("name") or item.get("signal") or item.get("evidence") or ""
        lines.append(f"  - {safe_text(item)}")
    return lines


def _remediation(model):
    signals = model["summary"]["signals"]
    ids = {s.get("id") for s in signals}
    steps = []
    if any(i in ids for i in ("hardcoded_secret", "static_crypto_key", "static_iv", "exposed_key_iv_pair")):
        steps.append("Move static keys/IVs/secrets out of client bundles into a server-side credential store.")
    if "sensitive_storage" in ids:
        steps.append("Replace client-side token storage with short-lived sessions, httpOnly cookies, or server-held state.")
    if "dom_injection" in ids:
        steps.append("Sanitize DOM input before innerHTML/insertAdjacentHTML and use textContent where possible.")
    if "unsafe_runtime" in ids:
        steps.append("Remove eval / new Function paths and replace with safe, whitelisted logic.")
    if "client_side_crypto" in ids:
        steps.append("Never rely on browser-side crypto for authorization; enforce encryption rules server-side.")
    if "obfuscation" in ids:
        steps.append("Review obfuscated/decoded paths for embedded control logic before trusting them.")
    if "runtime_eval" in ids or "runtime_string_timer" in ids:
        steps.append("Remove browser-side eval / string-timer execution paths; use a safe parser or whitelisted logic instead.")
    if "runtime_dom_sink" in ids:
        steps.append("Audit runtime DOM writes and replace innerHTML/insertAdjacentHTML/document.write with textContent or DOM APIs.")
    if "runtime_sensitive_storage" in ids:
        steps.append("Move runtime-stored secrets/session material into httpOnly cookies or server-held short-lived sessions.")
    if "data_exfiltration_candidate" in ids or "runtime_data_exfiltration_candidate" in ids:
        steps.append("Review script-to-external-domain data flows; limit third-party scripts and block unnecessary external transmission.")
    if "api_surface" in ids or model["summary"]["transport"]:
        steps.append("Validate every exposed endpoint and apply server-side authorization + rate limiting.")
    if not steps:
        steps.append("No high-confidence risk requires immediate action; review the report's signal list for context.")
    return steps


def generate_report(results, ai_summary=None, metadata=None, triage=None):
    """Generate a polished, structured text report."""
    model = build_report_model(results, ai_summary=ai_summary, metadata=metadata,
                               triage=triage)
    summary = model["summary"]
    report = []

    report.append("============================================================")
    report.append(" SCRIPTSENTRY · JAVASCRIPT ANALYSIS REPORT")
    report.append("============================================================")
    report.append(f" Engine      : {model['meta']['engine']} v{model['meta']['engine_version']}")
    if is_dev_build():
        report.append(" Status      : UNDER DEVELOPMENT — pre-release, not a published/stable build")
    report.append(f" Source      : {model['meta']['source'] or 'inline snippet'}")
    report.append(f" Generated   : {model['meta']['generated_at'] or 'now'}")
    report.append(f" Files       : {summary['total_files']}")
    report.append(f" Signals     : {summary['total_findings']}")
    report.append(f" Overall Risk: {summary['risk_label']} ({summary['total_score']})")
    report.append("============================================================\n")

    # Plain-language layer first: a manager reads this far and no further.
    exec_summary = executive_summary(model, results)
    report.append("========== WHAT THIS RESULT MEANS (PLAIN LANGUAGE) ==========")
    report.append(f"  {exec_summary['verdict']}")
    report.append(f"  {exec_summary['counts_in_words']}")
    for item in exec_summary["findings_in_plain_terms"]:
        where = f" [{item['where']}]" if item["where"] else ""
        triage = f" [triaged: {item['triage']}]" if item.get("triage") else ""
        report.append(f"  - {item['title']} ({item['severity'].lower()}){where}{triage}")
        report.append(f"    What it means: {item['meaning']}")
        report.append(f"    What to do:    {item['action']}")
        if item.get("triage_note"):
            report.append(f"    Triage note:  {item['triage_note']}")
    if exec_summary["what_to_do_first"]:
        report.append("  Do these first: " + "; ".join(exec_summary["what_to_do_first"]) + ".")
    report.append("")

    report.append("========== EXECUTIVE SUMMARY ==========")
    report.append(f"  - Risk posture: {summary['risk_label']} with {summary['total_findings']} findings across {summary['total_files']} file(s).")
    if model["all_endpoints"]:
        report.append(f"  - Mapped {len(model['all_endpoints'])} endpoints and {len(summary['transport'])} transport channel(s).")
    if summary["signal_counts"]:
        report.append("  - Signal mix: " + ", ".join(f"{k.lower()}={v}" for k, v in summary["signal_counts"].items()))
    if model["all_dependencies"]:
        report.append(f"  - Candidate dependencies: {', '.join(model['all_dependencies'][:12])}")
    if model["ai_summary"].get("executive_summary"):
        for line in model["ai_summary"]["executive_summary"][:4]:
            report.append(f"  - {safe_text(line)}")

    # Top risks
    report.append("\n========== SCAN COVERAGE & RELIABILITY ==========")
    for label, value in scan_reliability(model, results):
        report.append(f"  - {label}: {safe_text(value)}")

    report.append("\n========== TOP RISK SIGNALS ==========")
    top = sorted(summary["signals"], key=lambda s: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(s.get("severity", "INFO"), 4))[:12]
    if not top:
        report.append("  - No structured risk signals raised.")
    for sig in top:
        report.append(f"  [{sig.get('severity','INFO')}] {sig.get('title','')} — {sig.get('file','')}")
        evidence = sig.get("evidence", [])
        if isinstance(evidence, str):
            evidence = [evidence]
        elif isinstance(evidence, (list, tuple)):
            # Flatten nested lists (e.g. key-material pairs) without iterating
            # a plain string character-by-character.
            flat = []
            for item in evidence:
                if isinstance(item, (list, tuple)):
                    flat.extend(str(x) for x in item)
                else:
                    flat.append(item)
            evidence = flat
        for item in list(evidence)[:2]:
            text = safe_text(item)
            if text.strip():
                report.append(f"      • {text.strip()[:200]}")

    # Category summary
    report.append("\n========== FINDING COUNTS ==========")
    for key, value in summary["categories"].items():
        if value:
            report.append(f"  {key.replace('_',' ').title():24} {value}")

    # Detailed per-file
    report.append("\n\n========== DETAILED ANALYSIS ==========")
    for norm in model["files"]:
        report.append(f"\n==== {norm['name']} ====")
        if norm.get("origin") and norm["origin"] != norm["name"]:
            report.append(f"  Origin: {safe_text(norm['origin'])}")
        report.append(f"  Score: {norm['score']} · Risk: {norm['risk']} · Confidence: {norm['confidence'] or 'n/a'}")
        if norm.get("file_size"):
            report.append(f"  Size: {norm['file_size']} bytes · Lines: {norm['line_count']}")

        if norm["real_crypto_detected"]:
            report.append("\n[🔥 REAL CRYPTO IMPLEMENTATION DETECTED]")
            for flow in _crypto_flow_text(norm["crypto_flows"])[:12]:
                report.append(f"  - {safe_text(flow)}")

        if norm["crypto"]:
            report.extend(_txt_section("Crypto Routines", norm["crypto"], 10))
        if norm["keys"]:
            report.extend(_txt_section("Crypto Keys", norm["keys"], 8))
        if norm["ivs"]:
            report.extend(_txt_section("IV / Nonce", norm["ivs"], 8))
        if norm["secrets"]:
            report.extend(_txt_section("Secrets & Credentials", norm["secrets"], 8))
        if norm["headers"]:
            report.extend(_txt_section("Headers", norm["headers"], 8))
        if norm["secret_analysis"]:
            report.extend(_txt_section("Secret Analysis", [f"{x.get('kind','secret')}:{x.get('classification','')}" for x in norm["secret_analysis"]], 8))
        if norm["auth_summary"]:
            report.extend(_txt_section("Authentication Analysis", [x.get("type") if isinstance(x, dict) else x for x in norm["auth_summary"]], 8))
        if norm["api_inventory"]:
            report.extend(_txt_section("API Inventory", [f"{x.get('kind','api')}:{x.get('endpoint','')}" for x in norm["api_inventory"]], 12))
        if norm["endpoints"]:
            report.extend(_txt_section("Endpoints", norm["endpoints"], 12))
        if norm["api_calls"]:
            report.extend(_txt_section("API Calls", norm["api_calls"], 12))
        if norm["storage_analysis"] or norm["storage"]:
            storage_items = [x if isinstance(x, str) else f"{x.get('storage','storage')}:{x.get('classification','')}" for x in (norm["storage_analysis"] or norm["storage"])]
            report.extend(_txt_section("Storage Analysis", storage_items, 8))
        if norm["config_summary"]:
            report.extend(_txt_section("Configuration Analysis", [x.get("name") if isinstance(x, dict) else x for x in norm["config_summary"]], 8))
        if norm["hardcoded_configs"]:
            report.extend(_txt_section("Hardcoded Config", norm["hardcoded_configs"], 8))
        if norm["technology_stack"]:
            tech = [f"{x.get('name')} {x.get('version','')}".strip() if isinstance(x, dict) else x for x in norm["technology_stack"]]
            report.extend(_txt_section("Technology Stack", tech, 8))
        if norm["dependency_scan"]:
            report.extend(_txt_section("Dependency Scan", [f"{x.get('name')} ({x.get('kind','')})" if isinstance(x, dict) else x for x in norm["dependency_scan"]], 12))
        if norm["dom_risks"]:
            report.extend(_txt_section("DOM Risks", norm["dom_risks"], 8))
        if norm["suspicious_calls"]:
            report.extend(_txt_section("Suspicious Calls", norm["suspicious_calls"], 8))
        if norm["decoded_strings"]:
            report.extend(_txt_section("Decoded / Obfuscated", norm["decoded_strings"], 8))
        if norm["obfuscation_analysis"].get("evidence"):
            report.extend(_txt_section("Obfuscation Evidence", norm["obfuscation_analysis"].get("evidence", []), 6))
        if norm["data_flow_summary"]:
            report.extend(_txt_section("Data Flow Summary", norm["data_flow_summary"], 8))
        if norm["dataflows"]:
            report.append("\n[Source→Sink Data Flows]")
            for flow in norm["dataflows"][:12]:
                report.append(
                    f"  - [{flow.get('severity', 'MEDIUM')}] {flow.get('type', flow.get('id', 'flow'))} "
                    f"{flow.get('source', '')} → {flow.get('sink', '')} "
                    f"(L{flow.get('line', 0)}, {flow.get('status', 'potential')})"
                )
                if flow.get("flow"):
                    report.append(f"      path: {' → '.join(flow['flow'][:8])}")
        if norm["framework_findings"]:
            report.extend(_txt_section(
                "Framework Risks",
                [f"{x.get('framework', '')}: {x.get('type', x.get('id', ''))} — {x.get('sink', '')}" if isinstance(x, dict) else x for x in norm["framework_findings"]],
                10,
            ))
        if norm["attack_surface"]:
            asrf = norm["attack_surface"] or {}
            if asrf.get("endpoints"):
                report.extend(_txt_section(
                    "Attack Surface · Endpoints",
                    [f"{e.get('method', 'GET')} {e.get('url', '')}" for e in asrf.get("endpoints", [])[:16]],
                    16,
                ))
            if asrf.get("websockets") or asrf.get("sse"):
                report.extend(_txt_section(
                    "Attack Surface · Realtime",
                    [f"{w.get('kind', 'WS')} {w.get('url', '')}" for w in (asrf.get("websockets", []) + asrf.get("sse", []))[:12]],
                    12,
                ))
            if asrf.get("hash_routes"):
                report.extend(_txt_section(
                    "Attack Surface · SPA hash routes (client-side, not HTTP endpoints)",
                    [f"#{r.get('route', '')}" + ("  [hidden/internal]" if r.get("internal") else "")
                     for r in asrf.get("hash_routes", [])[:10]],
                    10,
                ))
            if asrf.get("auth_hints") or asrf.get("internal_endpoints"):
                extras = [f"auth: {a.get('type', a)}" for a in asrf.get("auth_hints", [])[:6]]
                extras += [f"internal: {e.get('method', 'GET')} {e.get('url', '')}" for e in asrf.get("internal_endpoints", [])[:6]]
                report.extend(_txt_section("Attack Surface · Auth/Internal", extras, 12))
        if norm["notable_features"]:
            report.extend(_txt_section("Notable Features", norm["notable_features"], 10))
        if norm["ast_analysis"]:
            ast_meta = norm["ast_analysis"]
            report.append(f"\n[🧠 AST Profile] imports={len(ast_meta.get('imports',[]))} exports={len(ast_meta.get('exports',[]))} functions={len(ast_meta.get('functions',[]))} classes={len(ast_meta.get('classes',[]))} complexity={ast_meta.get('complexity',0)}")
            if ast_meta.get("parse_error"):
                report.append(f"  - AST parse note: {safe_text(ast_meta['parse_error'])}")
            if ast_meta.get("imports"):
                report.extend(_txt_section("Imports", [i.get("source") for i in ast_meta["imports"]], 12))

        # Per-file findings
        if norm["findings"]:
            report.append("\n[Findings]")
            for finding in norm["findings"]:
                report.append(f"  - {safe_text(finding)}")

    # Script intelligence
    if model.get("script_inventory"):
        report.append("\n\n========== SCRIPT INVENTORY ==========")
        for script in model["script_inventory"][:40]:
            risk = script.get("risk") or {}
            report.append(f"  - {safe_text(script.get('name'))} · {script.get('party') or 'unknown'} · {script.get('load_method')} · risk {risk.get('score', 0)}/100")
            caps = ", ".join(script.get("capabilities", {}).get("reads", []) + script.get("capabilities", {}).get("writes", []))
            if caps:
                report.append(f"      behavior: {safe_text(caps)}")
            external = script.get("capabilities", {}).get("external_destinations", [])
            if external:
                domains = sorted({d.get("domain", "") for d in external if isinstance(d, dict)})
                report.append(f"      external destinations: {safe_text(', '.join(domains[:6]))}")
            api_names = [a.get("label") for a in script.get("browser_apis", []) if isinstance(a, dict) and a.get("enabled")]
            if api_names:
                report.append(f"      browser APIs: {safe_text(', '.join(api_names[:8]))}")

    # Runtime evidence
    runtime = model.get("runtime") or {}
    if runtime:
        report.append("\n\n========== RUNTIME EVIDENCE ==========")
        if runtime.get("captured"):
            report.append(f"  - Status: captured in {runtime.get('duration_ms', 0)} ms")
            report.append(f"  - Final URL: {safe_text(runtime.get('final_url') or runtime.get('url'))}")
            report.append(f"  - Requests: {len(runtime.get('requests', []) or [])} · Console: {len(runtime.get('console', []) or [])} · Errors: {len(runtime.get('page_errors', []) or [])}")
            report.append(f"  - EVAL calls: {len(runtime.get('eval_calls', []) or [])} · DOM sinks: {len(runtime.get('dom_sinks', []) or [])} · WebSockets: {len(runtime.get('websockets', []) or [])}")
            for item in runtime.get("requests", []) or []:
                report.append(f"      {safe_text(item.get('method', 'GET'))} {safe_text(item.get('url', ''))} [{safe_text(item.get('status', ''))}]")
        else:
            report.append(f"  - Status: {safe_text(runtime.get('status') or 'unavailable')}")
            report.append(f"  - Note: {safe_text(runtime.get('reason') or 'Runtime capture was not performed.')}")

    # Global summary
    report.append("\n\n========== GLOBAL SUMMARY ==========")
    report.append(f"  Overall risk: {summary['risk_label']} ({summary['total_score']})")
    if model["all_endpoints"]:
        report.append("\n[Mapped Endpoints]")
        for ep in model["all_endpoints"][:15]:
            report.append(f"  - {safe_text(ep)}")
    if summary["methods"]:
        report.append(f"\n[Detected HTTP methods] {' , '.join(summary['methods'])}")
    if summary["transport"]:
        report.append(f"\n[Transport Channels] {' , '.join(summary['transport'])}")

    # Remediation
    report.append("\n\n========== REMEDIATION PLAN ==========")
    for i, step in enumerate(_remediation(model), 1):
        report.append(f"  {i}. {step}")

    if model["ai_summary"].get("business_impact"):
        report.append("\n[Business Impact]")
        for line in model["ai_summary"]["business_impact"][:3]:
            report.append(f"  - {safe_text(line)}")

    report.append("\n[Methodology]")
    report.append("  - Regex + AST-based static analysis of client-side JavaScript.")
    report.append("  - Optional local headless-browser runtime evidence for dynamic loads, console errors and DOM sinks.")
    report.append("  - Findings are deterministic signals for triage, not proof of exploitation.")
    report.append("  - Always validate with server-side behavior and manual review.")

    return "\n".join(report)


# Report heading icons: the same stroke-SVG language the dashboard uses, kept
# inline so the exported HTML stays a single self-contained file.
_REPORT_ICONS = {
    "shield": '<path d="M12 3l7 3v5c0 4.6-3 7.7-7 9.3C8 18.7 5 15.6 5 11V6z"/>',
    "message": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    "pin": '<path d="M12 21s-7-5.8-7-11a7 7 0 0 1 14 0c0 5.2-7 11-7 11z"/><circle cx="12" cy="10" r="2.5"/>',
    "ruler": '<path d="M3 17.2L17.2 3 21 6.8 6.8 21z"/><path d="M8 16l1.5 1.5M11 13l1.5 1.5M14 10l1.5 1.5M17 7l1.5 1.5"/>',
    "signal": '<rect x="8" y="2" width="8" height="20" rx="4"/><circle cx="12" cy="7" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="12" cy="17" r="1.6"/>',
    "book": '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V2H6.5A2.5 2.5 0 0 0 4 4.5z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/>',
    "monitor": '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/>',
    "check": '<path d="M20 6L9 17l-5-5"/>',
    "cpu": '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    "key": '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
}


def _icon(name):
    body = _REPORT_ICONS.get(name)
    if not body:
        return ""
    return ('<svg class="icon" aria-hidden="true" focusable="false" viewBox="0 0 24 24" '
            'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
            f'stroke-linejoin="round">{body}</svg>')


def generate_html_report(results, ai_summary=None, metadata=None, triage=None):
    """Generate a self-contained, modern HTML report (exportable/shareable)."""
    model = build_report_model(results, ai_summary=ai_summary, metadata=metadata,
                               triage=triage)
    summary = model["summary"]
    exec_summary = executive_summary(model, results)
    risk_color = summary["risk_color"]

    def esc(v):
        return safe_text(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def items_html(items, limit=6):
        if not items:
            return "<li class=\"muted\">none</li>"
        return "".join(
            f"<li>{esc(item)}</li>"
            for item in list(items)[:limit]
        )

    def dict_items(items, template, limit=6):
        if not items:
            return "<li class=\"muted\">none</li>"
        parts = []
        for item in list(items)[:limit]:
            if isinstance(item, dict):
                flag = getattr(item, "get", None)
                text = template(item) if flag else str(item)
            else:
                text = str(item)
            parts.append(f"<li>{esc(text)}</li>")
        return "".join(parts)

    css = """
    @page { margin: 18mm; }
    * { box-sizing: border-box; }
    .icon { display:inline-block; width:1em; height:1em; flex:none; vertical-align:-0.125em; }
    @media print {
      /* Browsers drop background colors by default: the dark gradient header
         would print as light text on white paper. Print gets an explicit
         light theme: dark text, no shadows, and severity chips keep their
         colors via print-color-adjust (the one place color carries meaning). */
      html, body { background: #fff; }
      .page { box-shadow: none; border: none; border-radius: 0; max-width: 100%; margin: 0; }
      .hd { background: #fff; color: #0f2550; border-bottom: 2px solid #0f2550; }
      .hd .sub { color: #40516e; }
      .card, .sig, .stat, .sec, .file { break-inside: avoid; }
      h2 { break-after: avoid; }
      .sev, .pill, .risk, .stat b {
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }
      .sev-CRITICAL, .sev-HIGH { color: #fff; }
    }
    body { margin:0; background:#eef2f7; color:#172033; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
    .page { max-width: 1040px; margin: 24px auto; background:#fff; box-shadow: 0 18px 60px rgba(15,23,42,.16); border-radius:18px; overflow:hidden; }
    .hd { padding: 30px 36px; background: linear-gradient(135deg,#0b1b3a,#102a4c 48%,#14365c); color:#eaf4ff; }
    .hd h1 { margin:0; font-size:30px; letter-spacing:-.02em; }
    .hd .sub { margin-top:8px; color:#9dc3e6; font-size:14px; }
    .hd .risk { display:inline-block; margin-top:16px; padding:9px 16px; border-radius:999px; font-weight:800; font-size:15px; background:#RISK; color:#08111f; }
    .grid { display:grid; grid-template-columns: repeat(4,1fr); gap:12px; padding:22px 36px 8px; }
    .stat { background:#f7fafc; border:1px solid #e5e9f1; border-radius:14px; padding:16px; }
    .stat b { display:block; font-size:26px; }
    .stat span { color:#6b7891; font-size:12px; text-transform:uppercase; letter-spacing:.08em; }
    .body { padding: 18px 36px 40px; }
    h2 { margin: 30px 0 12px; font-size:19px; color:#0f2550; }
    .card { border:1px solid #e5e9f1; border-radius:14px; padding:18px; margin:12px 0; }
    .file-head { display:flex; align-items:center; justify-content:space-between; gap:12px; }
    .file-head h3 { margin:0; font-size:16px; color:#0f2550; }
    .pill { padding:4px 10px; border-radius:999px; font-size:11px; font-weight:800; color:#08111f; background:#RISK; }
    .cols { display:grid; grid-template-columns:repeat(2,1fr); gap:14px; margin-top:14px; }
    .sec { background:#f7fafc; border:1px solid #e5e9f1; border-radius:12px; padding:14px; }
    .sec h4 { margin:0 0 8px; font-size:12px; color:#40516e; text-transform:uppercase; letter-spacing:.08em; }
    ul { margin:0; padding-left:18px; color:#2b3a56; font-size:13px; line-height:1.7; }
    .muted { color:#9aa7bd; font-style:italic; }
    .sig { display:flex; gap:10px; align-items:flex-start; border-left:3px solid #RISK; padding:9px 0 9px 12px; }
    .sig b { color:#0f2550; }
    .sev { font-size:10px; font-weight:800; padding:2px 7px; border-radius:999px; }
    .sev-CRITICAL { background:#ff4d6d; color:#fff; }
    .sev-HIGH { background:#ff9f43; color:#fff; }
    .sev-MEDIUM { background:#ffd166; color:#3d3100; }
    .sev-LOW { background:#22d3ee; color:#06303a; }
    .sev-INFO { background:#8b5cf6; color:#fff; }
    .bars { display:grid; gap:8px; margin-top:8px; }
    table.kv { width:100%; border-collapse:collapse; font-size:13px; }
    table.kv th { text-align:left; width:32%; padding:7px 12px 7px 0; color:#40516e; font-weight:700; vertical-align:top; }
    table.kv td { padding:7px 0; color:#2b3a56; }
    table.kv tr + tr th, table.kv tr + tr td { border-top:1px solid #eef1f6; }
    .bar { display:grid; grid-template-columns:140px 1fr 34px; gap:10px; align-items:center; font-size:12px; color:#40516e; }
    .track { height:9px; border-radius:9px; background:#e5e9f1; overflow:hidden; }
    .track i { display:block; height:100%; border-radius:9px; background:#22d3ee; }
    .foot { padding:18px 36px; border-top:1px solid #e5e9f1; color:#6b7891; font-size:12px; background:#f7fafc; }
    .remed { background:#f2fbfb; border:1px solid #c7eef2; border-radius:14px; padding:16px 18px; margin-top:10px; }
    @media (max-width:760px){ .grid{grid-template-columns:repeat(2,1fr);} .cols{grid-template-columns:1fr;} .hd,.body{padding-left:20px;padding-right:20px;} }
    /* Portable report theme: same workspace palette, no remote font/assets. */
    @media screen {
      :root { color-scheme: dark; }
      body { background:#0a101b; color:#f0f2f5; font-family:system-ui,sans-serif; }
      .page { background:#111c2c; border:1px solid #26354c; border-radius:8px; box-shadow:none; }
      .hd { background:#111c2c; border-bottom:1px solid #26354c; color:#f0f2f5; }
      .hd .sub,.stat span,.muted,.sec h4,.bar,.foot { color:#a5abb6; }
      h2,.file-head h3,.sig b { color:#f0f2f5; }
      ul,table.kv td,table.kv th { color:#c4c9d2; }
      .stat,.sec,.remed,.foot { background:#121419; border-color:#26354c; border-radius:6px; }
      .card { border-color:#26354c; border-radius:6px; }
      .sig { border-left:0; border-bottom:1px solid #26354c; padding:12px 0; }
      .track { background:#343b47; }.track i { background:#69efd0; }
      table.kv tr + tr th,table.kv tr + tr td { border-color:#26354c; }
      a { color:#b6d0ff; }
    }
    @media (max-width:500px) { .page { margin:12px; } .grid { padding:16px; } .bar { grid-template-columns:100px 1fr 24px; } .file-head { flex-wrap:wrap; } .hd h1 { font-size:24px; } }
    """.replace("#RISK", risk_color)

    html = [
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<title>ScriptSentry Report — {esc(summary['risk_label'])}</title>",
        f"<style>{css}</style></head><body><div class=\"page\">",
        "<div class=\"hd\">",
        "<h1>" + _icon("shield") + " ScriptSentry Analysis Report</h1>",
        "<div class=\"sub\">JS Intelligence Studio · " + esc(model["meta"]["source"] or "inline snippet") + " · " + esc(model["meta"]["generated_at"] or "now") + "</div>",
        f"<span class=\"risk\">RISK: {esc(summary['risk_label'])} · SCORE {summary['total_score']}</span>",
        "</div>",
        "<div class=\"grid\">",
        f"<div class=\"stat\"><b>{summary['total_files']}</b><span>Files</span></div>",
        f"<div class=\"stat\"><b>{summary['total_findings']}</b><span>Findings</span></div>",
        f"<div class=\"stat\"><b>{len(model['all_endpoints'])}</b><span>Endpoints</span></div>",
        f"<div class=\"stat\"><b>{len(summary['transport'])}</b><span>Transport</span></div>",
        "</div>",
        "<div class=\"body\">",
        f"<h2>{_icon('message')} What This Result Means</h2>",
        "<div class=\"card\">"
        + f"<p><b>{esc(exec_summary['verdict'])}</b></p>"
        + f"<p>{esc(exec_summary['counts_in_words'])}</p>"
        + "".join(
            "<div class=\"sig\"><span class=\"sev sev-" + esc(item["severity"]) + "\">" + esc(item["severity"]) + "</span>"
            + "<div><b>" + esc(item["title"]) + ("</b> — <i>" + esc(item["where"]) + "</i>" if item["where"] else "</b>")
            + (" <span class=\"muted\">[triaged: " + esc(item["triage"]) + "]</span>" if item.get("triage") else "")
            + "<br><span>" + esc(item["meaning"]) + "</span>"
            + ("<br><span class=\"muted\"><b>Triage note:</b> " + esc(item["triage_note"]) + "</span>" if item.get("triage_note") else "")
            + "<br><span><b>What to do:</b> " + esc(item["action"]) + "</span></div></div>"
            for item in exec_summary["findings_in_plain_terms"]
        )
        + "<p class=\"muted\">" + esc(" ".join(exec_summary["notes"])) + "</p>"
        + "</div>",
        f"<h2>{_icon('pin')} Executive Summary</h2>",
        "<div class=\"card\"><p>" + esc(f"Risk posture is {summary['risk_label'].lower()} with {summary['total_findings']} findings across {summary['total_files']} file(s).") + "</p>",
        "<div class=\"bars\">",
    ]

    # Category bars
    max_value = max(summary["categories"].values()) or 1
    for key, value in summary["categories"].items():
        if not value:
            continue
        pct = max(3, min(100, int(value * 100 / max_value)))
        html.append(f"<div class=\"bar\"><span>{esc(key.replace('_',' ').title())}</span><div class=\"track\"><i style=\"width:{pct}%\"></i></div><b>{value}</b></div>")
    html.append("</div></div>")

    # Coverage / reliability: what we saw, what we could not, how sure we are.
    html.append(f"<h2>{_icon('ruler')} Scan Coverage &amp; Reliability</h2><div class=\"card\"><table class=\"kv\">")
    for label, value in scan_reliability(model, results):
        html.append(f"<tr><th>{esc(label)}</th><td>{esc(value)}</td></tr>")
    html.append("</table></div>")

    # Signals
    html.append(f"<h2>{_icon('signal')} Top Risk Signals</h2><div class=\"card\">")
    top = sorted(summary["signals"], key=lambda s: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(s.get("severity", "INFO"), 4))[:12]
    if not top:
        html.append("<p class=\"muted\">No structured risk signals raised.</p>")
    for sig in top:
        sev = sig.get("severity", "INFO")
        html.append(f"<div class=\"sig\"><span class=\"sev sev-{esc(sev)}\">{esc(sev)}</span><div><b>{esc(sig.get('title',''))}</b> — {esc(sig.get('file',''))}<br><span>{esc(' · '.join([str(x) for x in (sig.get('evidence', []) or [])][:2]))}</span></div></div>")
    html.append("</div>")

    # Script inventory / behavior intelligence
    if model.get("script_inventory"):
        html.append(f"<h2>{_icon('book')} Script Inventory</h2>")
        for script in model["script_inventory"][:24]:
            caps = script.get("capabilities", {}) or {}
            risk = script.get("risk", {}) or {}
            reads = caps.get("reads", []) or []
            writes = caps.get("writes", []) or []
            external = caps.get("external_destinations", []) or []
            domains = sorted({d.get("domain", "") for d in external if isinstance(d, dict)})
            api_names = [a.get("label") for a in script.get("browser_apis", []) if isinstance(a, dict) and a.get("enabled")]
            html.append(
                f"<div class=\"card\"><div class=\"file-head\"><h3>{esc(script.get('name'))}</h3>"
                f"<span class=\"pill\">{esc(script.get('party') or 'unknown')} · risk {risk.get('score', 0)}/100</span></div>"
                f"<p style=\"color:#6b7891;font-size:12px\">{esc(script.get('load_method'))} · {esc(script.get('domain') or 'inline')} · {len(reads)} reads · {len(writes)} writes</p>"
                f"<div class=\"cols\">"
                f"<div class=\"sec\"><h4>Reads</h4><ul>{items_html(reads, 8)}</ul></div>"
                f"<div class=\"sec\"><h4>Writes</h4><ul>{items_html(writes, 8)}</ul></div>"
                f"<div class=\"sec\"><h4>External Destinations</h4><ul>{items_html(domains, 6)}</ul></div>"
                f"<div class=\"sec\"><h4>Browser APIs</h4><ul>{items_html(api_names, 8)}</ul></div>"
                f"</div></div>"
            )

    # Runtime evidence
    runtime = model.get("runtime") or {}
    if runtime:
        html.append(f"<h2>{_icon('monitor')} Runtime Evidence</h2><div class=\"card\">")
        if runtime.get("captured"):
            runtime_reqs = runtime.get("requests", []) or []
            html.append(f"<p class=\"muted\">Local headless-browser run · {runtime.get('duration_ms', 0)} ms · {len(runtime_reqs)} requests · {len(runtime.get('console', []) or [])} console entries · {len(runtime.get('dom_sinks', []) or [])} DOM sink writes</p>")
            runtime_rpf = [f"{r.get('method', 'GET')} {r.get('url', '')} [{r.get('status', '')}]" for r in runtime_reqs[:14]]
            html.append(f"<div class=\"sec\"><h4>Observed Requests</h4><ul>{items_html(runtime_rpf, 14)}</ul></div>")
            websockets = runtime.get("websockets", []) or []
            if websockets:
                html.append(f"<div class=\"sec\"><h4>WebSockets</h4><ul>{items_html(websockets, 8)}</ul></div>")
            dom_sinks = [str(x.get('sink', '')) + ': ' + str(x.get('value', '')) for x in runtime.get('dom_sinks', []) if isinstance(x, dict)]
            if dom_sinks:
                html.append(f"<div class=\"sec\"><h4>DOM Sinks</h4><ul>{items_html(dom_sinks, 8)}</ul></div>")
        else:
            runtime_note = runtime.get("reason") or "Runtime evidence status: {}".format(runtime.get("status", "unavailable"))
            html.append(f"<p class=\"muted\">{esc(runtime_note)}</p>")
        html.append("</div>")

    # Details per file
    html.append(f"<h2>{_icon('search')} Detailed Analysis</h2>")
    for norm in model["files"]:
        html.append(f"<div class=\"card\"><div class=\"file-head\"><h3>{esc(norm['name'])}</h3><span class=\"pill\">{esc(norm['risk'])} · {norm['score']}</span></div>")
        if norm.get("origin") and norm["origin"] != norm["name"]:
            html.append(f"<p style=\"color:#0f6fa8;font-size:12px;word-break:break-all\">origin: {esc(norm['origin'])}</p>")
        if norm.get("file_size"):
            html.append(f"<p style=\"color:#6b7891;font-size:12px\">{norm['file_size']} bytes · {norm['line_count']} lines · confidence {esc(norm.get('confidence') or 'n/a')}</p>")
        if norm["real_crypto_detected"]:
            html.append(f"<div class=\"sec\"><h4>Real Crypto Implementation</h4><ul>{items_html(_crypto_flow_text(norm['crypto_flows'])[:8], 8)}</ul></div>")
        html.append("<div class=\"cols\">")
        html.append(f"<div class=\"sec\"><h4>Secrets &amp; Credentials</h4><ul>{items_html(norm['secrets'], 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Crypto Keys &amp; IV</h4><ul>{items_html(list(norm['keys']) + list(norm['ivs']), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Authentication Analysis</h4><ul>{dict_items(norm['auth_summary'], lambda x: (x.get('type') or '') + ' — ' + (x.get('evidence') or ''), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>API Inventory</h4><ul>{dict_items(norm['api_inventory'], lambda x: (x.get('kind') or '') + ': ' + (x.get('endpoint') or ''), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Endpoints &amp; API Calls</h4><ul>{items_html(list(norm['endpoints']) + list(norm['api_calls']), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Storage Analysis</h4><ul>{dict_items(norm['storage_analysis'], lambda x: (x.get('storage') or '') + ' — ' + (x.get('classification') or ''), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Technology Stack</h4><ul>{dict_items(norm['technology_stack'], lambda x: (x.get('name') or '') + ' ' + (x.get('version') or ''), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Config &amp; Hardcoded Values</h4><ul>{items_html(list(norm['hardcoded_configs']) + list(norm['config_summary']), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>DOM &amp; Runtime Risks</h4><ul>{items_html(list(norm['dom_risks']) + list(norm['suspicious_calls']), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Obfuscation &amp; Decoded</h4><ul>{items_html(list(norm['decoded_strings']) + list(norm['obfuscation_analysis'].get('evidence', [])), 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Dependencies</h4><ul>{dict_items(norm['dependency_scan'], lambda x: (x.get('name') or '') + ' (' + (x.get('kind') or '') + ')', 6)}</ul></div>")
        html.append(f"<div class=\"sec\"><h4>Transport</h4><ul>{items_html(norm['transport'] + norm['request_methods'], 6)}</ul></div>")
        html.append("</div>")
        # VAPT-grade additions: flows, framework rules and attack surface.
        if norm["dataflows"]:
            flow_lines = []
            for flow in norm["dataflows"][:12]:
                msg = f"{flow.get('severity', 'MEDIUM')} · {flow.get('type', flow.get('id', 'flow'))} · {flow.get('source', '')} → {flow.get('sink', '')} (L{flow.get('line', 0)}, {flow.get('status', 'potential')})"
                if flow.get("flow"):
                    msg += " · " + " → ".join(flow["flow"][:9])
                flow_lines.append(esc(msg))
            flow_body = "<li>" + "</li><li>".join(flow_lines) + "</li>" if flow_lines else '<li class="muted">none</li>'
            html.append(f"<div class=\"sec\" style=\"margin-top:14px\"><h4>Source→Sink Data Flows</h4><ul>{flow_body}</ul></div>")
        if norm["framework_findings"]:
            html.append(f"<div class=\"sec\" style=\"margin-top:14px\"><h4>Framework Risks</h4><ul>{dict_items(norm['framework_findings'], lambda x: (x.get('framework') or '') + ': ' + (x.get('type') or x.get('id', '')) + ' — ' + (x.get('sink') or ''), 8)}</ul></div>")
        asrf = norm.get("attack_surface", {}) or {}
        if asrf.get("endpoints") or asrf.get("websockets") or asrf.get("sse") or asrf.get("auth_hints") or asrf.get("internal_endpoints") or asrf.get("hash_routes"):
            ep_lines = [f"{e.get('method', 'GET')} {e.get('url', '')}" for e in asrf.get("endpoints", [])[:12]]
            ep_lines += [f"{w.get('kind', 'WS')} {w.get('url', '')}" for w in (asrf.get("websockets", []) + asrf.get("sse", []))[:8]]
            ep_lines += [f"SPA route: #{r.get('route', '')}" for r in asrf.get("hash_routes", [])[:6]]
            ep_lines += [f"auth: {a.get('type', a)}" for a in asrf.get("auth_hints", [])[:4]]
            ep_lines += [f"internal: {e.get('method', 'GET')} {e.get('url', '')}" for e in asrf.get("internal_endpoints", [])[:4]]
            html.append(f"<div class=\"sec\" style=\"margin-top:14px\"><h4>Attack Surface</h4><ul>{items_html(ep_lines, 16)}</ul></div>")
        html.append("</div>")

    # Remediation
    html.append(f"<h2>{_icon('check')} Recommended Fixes</h2><div class=\"remed\"><ol>")
    for step in _remediation(model):
        html.append(f"<li>{esc(step)}</li>")
    html.append("</ol></div>")

    if model["ai_summary"].get("executive_summary"):
        html.append(f"<h2>{_icon('cpu')} AI Notes</h2><div class=\"card\"><ul>")
        for line in model["ai_summary"]["executive_summary"][:5]:
            html.append(f"<li>{esc(line)}</li>")
        html.append("</ul></div>")

    dev_note = " · <b>UNDER DEVELOPMENT</b> — pre-release build" if is_dev_build() else ""
    html.append(f"</div><div class=\"foot\">{ENGINE_NAME} v{ENGINE_VERSION}{dev_note} · deterministic regex + AST + taint signals · this is a triage report, not a proof of exploitation.</div>")
    html.append("</div></body></html>")
    return "\n".join(html)


def _all_unified_findings(model):
    """Return the richest unified finding list for structured exports."""
    flows = model["summary"].get("dataflows", []) or []
    findings = model["summary"].get("findings", []) or []
    return deduplicate_findings(list(findings) + list(flows))


def _csv_safe(value):
    """Neutralize spreadsheet formula injection in one CSV cell.

    Evidence, sources, sinks and file names come from the *scanned* (untrusted)
    code: a bundle can deliberately ship a value like ``=HYPERLINK(...)`` or
    ``=2+5|cmd|...`` and a paste can name its file ``=cmd|' /C calc'!A0.js``.
    Excel, Google Sheets and LibreOffice execute a cell that starts with
    ``=``, ``+``, ``-``, ``@`` or a tab/CR as a formula when the export is
    opened -- the standard OWASP mitigation is to prefix such cells with an
    apostrophe so they render as text.
    """
    text = str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def generate_csv_report(results, ai_summary=None, metadata=None, triage=None):
    """Generate a CSV export of unified findings."""
    import csv
    import io

    model = build_report_model(results, ai_summary=ai_summary, metadata=metadata,
                               triage=triage)
    findings = _all_unified_findings(model)
    fields = [
        "id", "type", "severity", "confidence", "status", "origin", "file", "line",
        "source", "sink", "flow", "evidence", "sanitization_detected", "framework",
        "evidence_type", "analysis_quality", "limitations", "observation",
        "triage_status", "triage_note",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for f in findings:
        flow = " -> ".join(str(x) for x in (f.get("flow", []) or []))
        limitations = "; ".join(str(x) for x in (f.get("limitations", []) or []))
        evidence = f.get("evidence", "")
        # Evidence is frequently a list (keys, IVs, secret candidates). Writing
        # it raw produced Python reprs like "['a', 'b']" in the export.
        if isinstance(evidence, (list, tuple)):
            evidence = " | ".join(str(x) for x in evidence)
        writer.writerow({
            "id": _csv_safe(f.get("id", "")),
            "type": _csv_safe(f.get("type", "")),
            "severity": _csv_safe(f.get("severity", "")),
            "confidence": _csv_safe(f.get("confidence", "")),
            "status": _csv_safe(f.get("status", "")),
            "origin": _csv_safe(f.get("origin", "") or f.get("file", "")),
            "file": _csv_safe(f.get("file", "")),
            "line": f.get("line", 0),
            "source": _csv_safe(f.get("source", "")),
            "sink": _csv_safe(f.get("sink", "")),
            "flow": _csv_safe(flow),
            "evidence": _csv_safe(evidence),
            "sanitization_detected": f.get("sanitization_detected", False),
            "framework": _csv_safe(f.get("framework", "")),
            "evidence_type": _csv_safe(f.get("evidence_type", "")),
            "analysis_quality": _csv_safe(f.get("analysis_quality", "")),
            "limitations": _csv_safe(limitations),
            "observation": f.get("observation", False),
            "triage_status": _csv_safe(f.get("triage_status", "")),
            "triage_note": _csv_safe(f.get("triage_note", "")),
        })
    return buf.getvalue()


def generate_sarif_report(results, ai_summary=None, metadata=None, triage=None):
    """Generate a SARIF 2.1.0 export of unified findings."""
    import json

    model = build_report_model(results, ai_summary=ai_summary, metadata=metadata,
                               triage=triage)
    findings = _all_unified_findings(model)
    rules_map = {}
    results_out = []
    for f in findings:
        rule_id = str(f.get("id") or f.get("type") or "unknown")
        if rule_id not in rules_map:
            # Plain-language title/meaning come from the same registry the
            # hosted rule reference is generated from; the CWE tag lets SARIF
            # consumers (GitHub code scanning, SonarQube imports) group by
            # weakness class, and helpUri points at the per-rule docs.
            plain = _plain_entry_for(f) or {}
            base_id = rule_id.split(":")[0].rstrip("_")
            cwe = next((CWE_MAP[key] for key in (rule_id, base_id)
                        if key in CWE_MAP), None)
            tags = [str(f.get("severity", "")).lower(), "security", "javascript"]
            if cwe:
                tags.append(f"cwe-{cwe}")
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": str(plain.get("plain") or f.get("type") or rule_id)},
                "fullDescription": {"text": str(plain.get("meaning") or f.get("type") or rule_id)},
                "helpUri": RULES_PAGE + "#" + rule_id.split(":")[0],
                "help": {"text": f"ScriptSentry finding: {f.get('type', rule_id)}"},
                "defaultConfiguration": {"level": _sarif_level(f.get("severity", "MEDIUM"))},
                "properties": {
                    "tags": tags,
                    "security-severity": _sarif_security_severity(f.get("severity", "MEDIUM")),
                },
            }
            if cwe:
                rules_map[rule_id]["properties"]["cwe"] = f"CWE-{cwe}"
        # SARIF 2.1.3 §3.30.13: startLine is 1-based (line 1 is the first
        # line). Unknown lines omit the region entirely -- a file-level
        # finding -- rather than claiming a line the engine does not know.
        start_line = coerce_line(f.get("line", 1))
        message = f.get("sink") or f.get("evidence") or f.get("type", rule_id)
        if f.get("source"):
            message = f"{f.get('source')} -> {message}"
        if f.get("flow"):
            message += " | path: " + " -> ".join(f.get("flow", [])[:6])
        observation = bool(f.get("observation", False))
        status = str(f.get("status", "") or "").lower()
        # A low-confidence observation is not a failed check: exporting it as
        # level=error makes CI gate on findings the engine itself calls
        # unproven, which is how a good scanner loses its audience.
        level = "note" if (observation or status in ("informational", "false_positive")) \
            else _sarif_level(f.get("severity", "MEDIUM"))
        result = {
            "ruleId": rule_id,
            "level": level,
            # SARIF has no severity field of its own; `rank` is the standard
            # place to express confidence (0-100) and `kind` the result state.
            "rank": _sarif_rank(f.get("confidence", "")),
            "kind": _sarif_kind(f.get("confidence", ""), status, observation),
            "message": {"text": str(message)[:1000]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("origin") or f.get("file", ""))},
                    # Only claim a line when the engine actually knows it.
                    **({"region": {"startLine": start_line}} if start_line >= 1 else {}),
                }
            }],
            "properties": {
                "confidence": f.get("confidence", ""),
                "security-severity": _sarif_security_severity(f.get("severity", "MEDIUM")),
                "status": f.get("status", ""),
                "source": f.get("source", ""),
                "sink": f.get("sink", ""),
                "sanitization_detected": f.get("sanitization_detected", False),
                "evidence_type": f.get("evidence_type", ""),
                "framework": f.get("framework", ""),
                "analysis_quality": f.get("analysis_quality", ""),
                "limitations": list(f.get("limitations", []) or []),
                "observation": bool(f.get("observation", False)),
            },
        }
        # Findings recovered from a bundle's source map point at the ORIGINAL
        # source file; say so explicitly so SARIF consumers can tell them
        # apart from findings that were found in the shipped bundle itself.
        if f.get("via"):
            result["properties"]["via"] = str(f["via"])
        # Server-side triage (core.triage): the workflow state ships as a
        # property, and a false-positive decision additionally becomes a
        # SARIF suppression -- the standard way consumers (e.g. GitHub code
        # scanning) show a dismissed alert.
        result_cwe = next((CWE_MAP[key] for key in (rule_id, rule_id.split(":")[0])
                           if key in CWE_MAP), None)
        if result_cwe:
            result["properties"]["cwe"] = f"CWE-{result_cwe}"
        triage_status = str(f.get("triage_status") or "")
        if triage_status:
            result["properties"]["triage"] = triage_status
            if f.get("triage_note"):
                result["properties"]["triageNote"] = str(f["triage_note"])[:300]
            if triage_status == "false_positive":
                result["suppressions"] = [{
                    "kind": "external",
                    "status": "rejected",
                    "justification": str(f.get("triage_note")
                                         or "Marked false positive in ScriptSentry triage")[:300],
                }]
        results_out.append(result)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ScriptSentry", "version": SARIF_TOOL_VERSION,
                               "informationUri": "https://github.com/AmitPal-CyberBuddy/ScriptSentry",
                               "rules": list(rules_map.values())}},
            "results": results_out,
        }],
    }, indent=2, ensure_ascii=False)


def _sarif_level(severity):
    return {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}.get(str(severity).upper(), "warning")


def _sarif_rank(confidence):
    """SARIF ``rank`` is confidence expressed as a percentage."""
    return {"low": 25.0, "medium": 50.0, "high": 75.0, "confirmed": 100.0}.get(
        str(confidence or "").lower(), 25.0)


def _sarif_security_severity(severity):
    """GitHub-style 0-10 score, so imported results sort correctly there."""
    return {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}.get(
        str(severity).upper(), "5.5")


def _sarif_kind(confidence, status, observation=False):
    """``fail`` only for evidence-backed, still-open findings."""
    if observation or status in ("informational", "false_positive"):
        return "informational"
    if str(confidence or "").lower() == "confirmed":
        return "fail"
    return "open"


# =========================================
# 🎨 DASHBOARD / GUI PAYLOAD
# =========================================
SEVERITY_COLORS = {
    "CRITICAL": "#ff4d6d",
    "HIGH": "#ff9f43",
    "MEDIUM": "#ffd166",
    "LOW": "#22d3ee",
    "INFO": "#8b5cf6",
}


def _severity_for(category, count):
    if count <= 0:
        return "INFO"
    if category in ("secrets", "keys", "ivs", "hardcoded_configs"):
        return "CRITICAL" if count >= 2 else "HIGH"
    if category in ("storage", "dom_risks", "suspicious_calls", "headers"):
        return "HIGH"
    if category in ("api_calls", "endpoints", "crypto", "auth_summary", "obfuscation"):
        return "MEDIUM"
    if category in ("technology_stack", "notable_features", "config_summary"):
        return "LOW"
    return "INFO"


def _clean_list(items, limit=8):
    out = []
    seen = set()
    for item in items or []:
        if isinstance(item, dict):
            text = safe_text(
                item.get("value", item.get("name", item.get("signal", item.get("stage", item.get("endpoint", item.get("storage", ""))))))
            ).strip()
        else:
            text = safe_text(item).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= limit:
            break
    return out


def _file_diagnostic(file_name, data):
    counts = {
        "secrets": len(data.get("secrets", []) or []),
        "keys": len(data.get("keys", []) or []),
        "ivs": len(data.get("ivs", []) or []),
        "crypto": len(data.get("crypto", []) or []),
        "endpoints": len(data.get("endpoints", []) or []),
        "headers": len(data.get("headers", []) or []),
        "api_calls": len(data.get("api_calls", []) or []),
        "storage": len(data.get("storage", []) or []),
        "dom_risks": len(data.get("dom_risks", []) or []),
        "suspicious_calls": len(data.get("suspicious_calls", []) or []),
        "hardcoded_configs": len(data.get("hardcoded_configs", []) or []),
        "decoded_strings": len(data.get("decoded_strings", []) or []),
        "technology_stack": len(data.get("technology_stack", []) or []),
        "notable_features": len(data.get("notable_features", []) or []),
        "dataflows": len(data.get("dataflows", []) or []),
        "framework_findings": len(data.get("framework_findings", []) or []),
        "findings": len(data.get("findings", []) or []),
    }
    # Per-file chip: same evidence-weighted model as the overall score.
    file_risk_model = file_risk(data)
    score, label = file_risk_model["score"], file_risk_model["label"]
    _, _, findings = score_risk(data)  # human-readable strings only
    ast = data.get("ast_analysis", {}) or {}
    signals = []
    seen_sig = set()
    for sig in data.get("risk_signals", []) or []:
        key = (sig.get("id"), sig.get("severity"), sig.get("title"))
        if key in seen_sig:
            continue
        seen_sig.add(key)
        signals.append({"id": sig.get("id"), "severity": sig.get("severity", "INFO"), "title": sig.get("title", ""), "evidence": _clean_list(sig.get("evidence", []), 3)})
    return {
        "name": file_name,
        "score": score,
        "risk": label,
        "color": SEVERITY_COLORS.get(label, "#22d3ee"),
        "confidence": safe_text(data.get("confidence", "")),
        "size": data.get("file_size", 0),
        "lines": data.get("line_count", 0),
        "counts": counts,
        "findings": findings,
        "signals": signals,
        "deps": _clean_list(data.get("dependency_scan", []), 8),
        "transport": _clean_list(data.get("transport", []), 8),
        "methods": _clean_list(data.get("request_methods", []), 8),
        "complexity": ast.get("complexity", 0),
        "module_system": ast.get("module_system", ""),
        "parse_error": ast.get("parse_error", ""),
        "imports_count": len(ast.get("imports", []) or []),
        "exports_count": len(ast.get("exports", []) or []),
        "functions_count": len(ast.get("functions", []) or []),
        "classes_count": len(ast.get("classes", []) or []),
        "dataflows": data.get("dataflows", [])[:12],
        "attack_surface": data.get("attack_surface", {}) or {},
        "framework_findings": data.get("framework_findings", [])[:12],
        "rich_findings": data.get("findings", [])[:20],
        "finding_statuses": data.get("finding_statuses", {}) or {},
        "crypto_flows": _crypto_flow_text(data.get("crypto_flows", []))[:12],
        "secrets": _clean_list(data.get("secret_analysis", []), 8) or _clean_list(data.get("secrets", []), 8),
        "keys": _clean_list(data.get("keys", []), 8),
        "ivs": _clean_list(data.get("ivs", []), 8),
        "endpoints": _clean_list(data.get("endpoints", []), 12),
        "api_calls": _clean_list(data.get("api_calls", []), 12),
        "storage": _clean_list(data.get("storage", []), 8),
        "dom_risks": _clean_list(data.get("dom_risks", []), 8),
        "suspicious": _clean_list(data.get("suspicious_calls", []), 8),
        "configs": _clean_list(data.get("hardcoded_configs", []), 8),
        "decoded": _clean_list(data.get("decoded_strings", []), 8),
        "tech": _clean_list(data.get("technology_stack", []), 8),
        "features": _clean_list(data.get("notable_features", []), 10),
        "data_flow": _clean_list(_flow_summary_text(data.get("data_flow_summary", [])), 8),
        "auth": _clean_list(data.get("auth_summary", []), 8),
        "obfuscation": _clean_list(data.get("obfuscation_analysis", {}).get("evidence", []), 8),
        "source_map": data.get("source_map", {}) or {},
        "analysis_warnings": _clean_list(data.get("analysis_warnings", []), 8),
    }


def build_dashboard_payload(results, ai_summary=None, metadata=None, triage=None):
    files = []
    totals = {}
    findings = []
    flow_count = 0
    overall = 0
    runtime_evidence = results.get("__runtime_evidence__") or {}
    runtime_findings = results.get("__runtime_findings__") or []
    scan_summary = results.get("__scan_summary__") or {}
    # Local artifact path -> origin URL. A URL scan keeps its bundles in a
    # temporary workspace that is deleted when the scan ends, so findings
    # must carry the URL they came from, not that path.
    url_by_path = dict(scan_summary.get("path_to_url") or {})
    page_url = runtime_evidence.get("url") or (metadata or {}).get("source", "")
    if page_url and not str(page_url).startswith(("http://", "https://")):
        page_url = ""
    script_inventory = build_script_intel(results, runtime_evidence, page_url)
    exfil_candidates = data_exfiltration_candidates(results, runtime_evidence, page_url)
    # Cross-scan diff recorded by the job runner (None when disabled).
    history_info = results.get("__history__") or None

    category_meta = [
        ("secrets", "Secrets & Credentials", "#ff4d6d", "shield"),
        ("keys", "Crypto Keys", "#ff9f43", "key"),
        ("ivs", "IV / Nonce", "#ffd166", "vial"),
        ("crypto", "Crypto Routines", "#f472b6", "lock"),
        ("endpoints", "Endpoints", "#22d3ee", "route"),
        ("api_calls", "API Calls", "#38bdf8", "bolt"),
        ("storage", "Storage", "#a78bfa", "database"),
        ("dom_risks", "DOM / XSS", "#fb7185", "bug"),
        ("suspicious_calls", "Suspicious Runtime", "#f97316", "alert"),
        ("hardcoded_configs", "Hardcoded Config", "#fbbf24", "gear"),
        ("decoded_strings", "Decoded / Obfuscated", "#34d399", "sparkles"),
        ("technology_stack", "Tech Stack", "#60a5fa", "layers"),
        ("notable_features", "Notable Features", "#c084fc", "star"),
        ("dataflows", "Source→Sink Flows", "#fb7185", "flow"),
        ("framework_findings", "Framework Risks", "#f97316", "layers"),
    ]

    all_signals = []
    all_deps = []
    all_methods = set()
    all_transport = set()
    all_flows = []
    all_findings = []

    for file_name, data in results.items():
        if str(file_name).startswith("__"):
            continue
        diag = _file_diagnostic(file_name, data)
        diag["origin"] = (url_by_path.get(file_name) or str(data.get("url") or "")
                           or ("" if str(file_name).startswith("runtime://") else file_name))
        intel_match = next((entry for entry in script_inventory if entry.get("path") == file_name or entry.get("name") == _basename_safe(file_name)), None)
        diag["script_intel"] = intel_match or {}
        files.append(diag)
        overall += diag["score"]
        for key, *_ in category_meta:
            totals[key] = totals.get(key, 0) + diag["counts"].get(key, 0)
        flow_count += len(diag["crypto_flows"])
        for finding in diag["findings"]:
            findings.append(finding)
        for flow in diag["dataflows"]:
            all_flows.append({**flow, "file": file_name, "origin": diag["origin"]})
        for finding in diag["rich_findings"]:
            all_findings.append({**finding, "file": finding.get("file", file_name),
            "origin": finding.get("origin") or diag["origin"]})
        flow_ids = {f.get("id") for f in diag["dataflows"]} | {f.get("id") for f in diag["framework_findings"]}
        for sig in diag["signals"]:
            if sig.get("id") in ("api_surface", "notable_features") or sig.get("id") in flow_ids:
                continue
            all_signals.append({**sig, "file": diag["name"]})
        # Source→sink data flows are the highest-value signals.
        for flow in diag["dataflows"]:
            all_signals.append({
                "id": flow.get("id", "dataflow"),
                "severity": flow.get("severity", "HIGH"),
                "title": flow.get("type", flow.get("id", "Source-to-sink flow")),
                "evidence": flow.get("evidence") or flow.get("sink", ""),
                "source": flow.get("source", ""),
                "sink": flow.get("sink", ""),
                "flow": flow.get("flow", []),
                "status": flow.get("status", "potential"),
                "confidence": flow.get("confidence", "medium"),
                "file": diag["name"],
            })
        for fw in diag["framework_findings"]:
            all_signals.append({
                "id": fw.get("id", "framework_finding"),
                "severity": fw.get("severity", "MEDIUM"),
                "title": fw.get("type", fw.get("id", "Framework risk")),
                "evidence": fw.get("evidence") or fw.get("sink", ""),
                "file": diag["name"],
                "status": fw.get("status", "potential"),
                "confidence": fw.get("confidence", "medium"),
            })
        all_deps.extend(diag["deps"])
        all_methods.update(diag["methods"])
        all_transport.update(diag["transport"])

    for runtime_finding in runtime_findings or []:
        if not isinstance(runtime_finding, dict):
            continue
        all_findings.append({**runtime_finding, "file": runtime_finding.get("file", runtime_evidence.get("url", ""))})
        all_signals.append({
            "id": runtime_finding.get("id", "runtime_finding"),
            "severity": runtime_finding.get("severity", "MEDIUM"),
            "title": runtime_finding.get("type", runtime_finding.get("id", "Runtime evidence")),
            "evidence": runtime_finding.get("evidence") or runtime_finding.get("sink", ""),
            "file": runtime_finding.get("file", runtime_evidence.get("url", "")),
            "status": runtime_finding.get("status", "needs_review"),
            "confidence": runtime_finding.get("confidence", "medium"),
            "evidence_type": runtime_finding.get("evidence_type", "runtime_browser"),
        })

    for candidate in exfil_candidates or []:
        if not isinstance(candidate, dict):
            continue
        all_findings.append(candidate)
        all_signals.append({
            "id": candidate.get("id", "data_exfiltration_candidate"),
            "severity": candidate.get("severity", "MEDIUM"),
            "title": candidate.get("type", candidate.get("id", "Data exfiltration candidate")),
            "evidence": candidate.get("evidence") or candidate.get("sink", ""),
            "file": candidate.get("file", ""),
            "status": candidate.get("status", "needs_review"),
            "confidence": candidate.get("confidence", "medium"),
            "evidence_type": candidate.get("evidence_type", "behavioral_correlation"),
        })

    all_signals = _dedupe_signals(all_signals)

    # Explainable overall risk: a weighted, evidence-tiered 0-100 score plus
    # the explicit "why" contributors and the top investigation priorities.
    risk_model = overall_risk(
        findings=all_findings,
        script_inventory=script_inventory,
        runtime=runtime_evidence,
    )
    risk_label = risk_model["label"]
    risk_color = SEVERITY_COLORS.get(risk_label, "#22d3ee")
    priorities = top_priorities(all_findings, script_inventory, limit=6)

    radar_values = []
    for key, *_ in category_meta:
        radar_values.append(min(100, (totals.get(key, 0) * 18)))
    radar_categories = [label for _, label, _, _ in category_meta]
    donut_labels = [label for key, label, _, _ in category_meta if totals.get(key, 0)]
    donut_values = [totals.get(key, 0) for key, _, _, _ in category_meta if totals.get(key, 0)]
    donut_colors = [color for key, _, color, _ in category_meta if totals.get(key, 0)]

    timeline = [
        {"stage": "Discovery", "label": "Files & entry points", "value": len(files), "icon": "search", "color": "#22d3ee"},
        {"stage": "Surface", "label": "Secrets & keys", "value": totals.get("secrets", 0) + totals.get("keys", 0) + totals.get("ivs", 0), "icon": "key", "color": "#ff4d6d"},
        {"stage": "Transport", "label": "APIs & endpoints", "value": totals.get("endpoints", 0) + totals.get("api_calls", 0), "icon": "bolt", "color": "#38bdf8"},
        {"stage": "Runtime", "label": "Storage & DOM", "value": totals.get("storage", 0) + totals.get("dom_risks", 0), "icon": "database", "color": "#a78bfa"},
        {"stage": "Crypto", "label": "Crypto flows", "value": flow_count, "icon": "lock", "color": "#f472b6"},
        {"stage": "Signal", "label": "Obfuscation & config", "value": totals.get("decoded_strings", 0) + totals.get("hardcoded_configs", 0), "icon": "sparkles", "color": "#34d399"},
    ]

    payload = {
        "meta": {
            "generated_at": metadata.get("generated_at", "") if metadata else "",
            "engine": ENGINE_NAME,
            "engine_version": ENGINE_VERSION,
            "release_status": RELEASE_STATUS,
            "dev_build": is_dev_build(),
            "analysis_mode": metadata.get("mode", "code") if metadata else "code",
            "ast_parser": parser_status(),
            "source": metadata.get("source", "") if metadata else "",
            "files": len(files),
            "runtime_evidence": bool(runtime_evidence.get("captured")),
            "scan_summary": scan_summary,
        },
        "summary": {
            "overall_score": risk_model["score"],
            "signal_score": overall,
            "risk_label": risk_label,
            "risk_color": risk_color,
            "risk_contributors": risk_model["contributors"],
            "risk_counts": risk_model["counts"],
            "priorities": priorities,
            "total_findings": risk_model["counts"]["findings"],
            "total_observations": risk_model["counts"]["observations"],
            "total_files": len(files),
            "skipped_files": scan_summary.get("skipped_files", 0),
            "bytes_scanned": scan_summary.get("bytes_scanned", 0),
            "total_bytes": scan_summary.get("total_bytes", 0),
            "total_discovered": scan_summary.get("total_discovered", len(files)),
            "runtime_status": scan_summary.get("runtime_status", "not_run"),
            "capped": bool(scan_summary.get("capped", False)),
            "crypto_flow_count": flow_count,
            "categories": [
                {"key": key, "label": label, "value": totals.get(key, 0),
                 "color": color, "icon": icon} for key, label, color, icon in category_meta
            ],
            "top_findings": list(dict.fromkeys(findings))[:6],
            "signals": all_signals,
            "dependencies": list(dict.fromkeys(all_deps))[:40],
            "methods": sorted(all_methods),
            "transport": sorted(all_transport),
            "dataflows": all_flows[:80],
            "findings": deduplicate_findings(all_findings)[:120],
        },
        "files": files,
        "radar": {"labels": radar_categories, "values": radar_values},
        "donut": {"labels": donut_labels, "values": donut_values, "colors": donut_colors},
        "timeline": timeline,
        "runtime_evidence": runtime_evidence,
        "runtime_findings": deduplicate_findings(runtime_findings),
        "script_inventory": script_inventory,
        "exfil_candidates": deduplicate_findings(exfil_candidates),
        "scan_summary": scan_summary,
        "ai_summary": ai_summary or {},
        # Cross-scan diff vs the previous scan of the same target (None on
        # the first recorded scan). history_info is None when recording is
        # disabled or the scan was not recorded.
        "history": history_info,
    }
    # Stamp every finding (and flow) with its server-side triage state and
    # the engine fingerprint, so the UI can render and *address* decisions.
    # Always runs: with no decisions yet, findings still get triage_fp.
    from core.triage import annotate_findings
    annotate_findings(payload["summary"].get("findings") or [], triage or {})
    annotate_findings(payload["summary"].get("dataflows") or [], triage or {})

    # Plain-language layer for the Overview card (managers/stakeholders).
    # Built from the same evidence the payload already carries, via the same
    # model contract the text/HTML exports use.
    actionable, observation_rows = split_findings(payload["summary"]["findings"])
    exec_model = {
        "summary": {**payload["summary"],
                    "actionable_findings": actionable,
                    "observations": observation_rows},
        "meta": payload["meta"],
        "scan_summary": scan_summary,
        "runtime": runtime_evidence,
        "files": files,
    }
    payload["executive_summary"] = executive_summary(exec_model, results)
    return payload



def generate_json_report(results, ai_summary=None, metadata=None, triage=None):
    """Complete machine-readable export: raw results + both report models."""
    payload = {
        "metadata": metadata or {},
        "results": {key: value for key, value in (results or {}).items()
                    if not str(key).startswith("__")},
        "runtime_evidence": (results or {}).get("__runtime_evidence__"),
        "runtime_findings": (results or {}).get("__runtime_findings__", []),
        "report_model": build_report_model(results, ai_summary=ai_summary,
                                           metadata=metadata, triage=triage),
        "dashboard": build_dashboard_payload(results, ai_summary=ai_summary,
                                             metadata=metadata, triage=triage),
        "ai_summary": ai_summary or {},
    }
    # The plain-language layer, from the already-built report model.
    payload["executive_summary"] = executive_summary(payload["report_model"], results)
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def generate_openapi_report(results, metadata=None):
    """Render the discovered API surface as an OpenAPI 3.1 document.

    This is an *inventory*, not a schema: every path/operation was observed
    in shipped JavaScript (fetch/xhr/axios/websocket/graphql patterns), so
    descriptions say so and request/response schemas are intentionally
    absent. The value is a starting point for security review and contract
    tooling, exported from the same deduplicated attack-surface model the
    dashboard uses.
    """
    model = build_report_model(results, metadata=metadata)
    surface = model.get("attack_surface") or {}
    metadata = metadata or {}
    source = str(metadata.get("source") or "")

    servers = {}
    paths = {}
    MAX_PATHS = 300

    def _split_target(raw_url):
        raw_url = str(raw_url or "").strip()
        if not raw_url:
            return "", ""
        if raw_url.startswith(("http://", "https://", "ws://", "wss://")):
            parsed = urlparse(raw_url)
            scheme = {"ws": "http", "wss": "https"}.get(parsed.scheme, parsed.scheme)
            server = f"{scheme}://{parsed.netloc}" if parsed.netloc else ""
            path = parsed.path or "/"
            return server, path
        path = raw_url.split("?", 1)[0]
        return "", path if path.startswith("/") else f"/{path}"

    def _operation(endpoint, method):
        origin = str(endpoint.get("origin") or endpoint.get("script") or "")
        operation = {
            "tags": ["discovered"],
            "summary": f"Discovered {method.upper()} target",
            "description": (
                "Observed in shipped JavaScript by static analysis"
                + (f" ({origin})" if origin else "")
                + "; not a documented contract."
            ),
            "x-internal": bool(endpoint.get("internal")),
        }
        params = []
        for name in (endpoint.get("params") or [])[:20]:
            params.append({"name": str(name), "in": "query", "required": False,
                           "schema": {"type": "string"}})
        if params:
            operation["parameters"] = params
        if endpoint.get("body_fields"):
            operation["x-body-fields"] = list(endpoint["body_fields"])[:20]
        if endpoint.get("headers"):
            operation["x-header-hints"] = sorted({str(h) for h in endpoint["headers"]})[:15]
        if endpoint.get("auth"):
            operation["x-auth-hints"] = [str(endpoint["auth"])]
        return operation

    for endpoint in surface.get("endpoints") or []:
        if len(paths) >= MAX_PATHS:
            break
        if not isinstance(endpoint, dict):
            continue
        server, path = _split_target(endpoint.get("url"))
        if not path or path.endswith((".js", ".mjs", ".css", ".png", ".jpg", ".svg", ".woff2")):
            continue
        if server:
            servers.setdefault(server, True)
        method = str(endpoint.get("method") or "get").lower()
        if method not in ("get", "post", "put", "patch", "delete", "head", "options"):
            method = "get"
        entry = paths.setdefault(path, {})
        if method not in entry:
            entry[method] = _operation(endpoint, method)

    document = {
        "openapi": "3.1.0",
        "info": {
            "title": "Discovered API surface" + (f" — {source}" if source else ""),
            "summary": "Endpoints observed in shipped JavaScript by ScriptSentry static analysis.",
            "description": (
                "Generated from the analyzer's endpoint inventory (fetch/XHR/axios/"
                "beacon patterns, WebSocket and SSE endpoints, GraphQL operations). "
                "Paths are *observations*, not a documented contract; request and "
                "response schemas are intentionally omitted."
            ),
            "version": ENGINE_VERSION,
        },
        "paths": dict(sorted(paths.items())),
        "x-generated": {
            "generator": f"ScriptSentry {ENGINE_VERSION}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "endpoint_count": len(paths),
        },
    }
    if servers:
        document["servers"] = [{"url": server} for server in sorted(servers)[:20]]
    if surface.get("websockets"):
        document["x-websockets"] = [w.get("url") for w in surface["websockets"] if isinstance(w, dict)][:40]
    if surface.get("sse"):
        document["x-server-sent-events"] = [s.get("url") for s in surface["sse"] if isinstance(s, dict)][:40]
    if surface.get("graphql"):
        document["x-graphql"] = surface["graphql"]
    if surface.get("auth_hints"):
        document["x-auth-schemes"] = list({str(h.get("type") or h) for h in surface["auth_hints"] if isinstance(h, dict) or True})[:20]
    if surface.get("hash_routes"):
        # Client-side SPA routes live in the shipped bundle, not on the wire;
        # they are a review hint, so they go under an extension, never "paths".
        seen_routes = set()
        x_routes = []
        for route in surface["hash_routes"]:
            if not isinstance(route, dict):
                continue
            name = str(route.get("route") or "")
            if not name or name in seen_routes:
                continue
            seen_routes.add(name)
            x_routes.append({"route": f"#{name}", "internal": bool(route.get("internal"))})
        document["x-spa-hash-routes"] = x_routes[:100]
    return json.dumps(document, indent=2, ensure_ascii=False, default=str)
