"""Optional nmap/Nuclei adapters. Native checks always remain available.

Only engine names cross the API boundary, never command-line strings, binary
paths or template paths. Paths are trusted operator configuration on the server.
External results retain provenance and never imply analyst confirmation.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from core.engine_process import engine_environment, run_process
from core.engine_scope import ScopeProxy, pin_target
from core.engine_templates import stage_templates

ENGINE_NAMES = ("native", "nmap", "nuclei")
ENGINE_BUDGETS = {"fast": 60, "balanced": 180, "thorough": 600}
NMAP_PORTS = {"fast": 100, "balanced": 1000, "thorough": 65535}


def resolve_engines(engines=None):
    if engines is None:
        return ["native"]
    if not isinstance(engines, (list, tuple)) or not engines:
        raise ValueError("engines must be a non-empty list: native, nmap, nuclei")
    if any(not isinstance(e, str) or e not in ENGINE_NAMES for e in engines):
        raise ValueError("Unknown engine; choose native, nmap, nuclei")
    return [e for e in ENGINE_NAMES if e == "native" or e in engines]


def binary_path(engine):
    configured = os.environ.get(f"SCRIPTSENTRY_{engine.upper()}_BIN")
    return shutil.which(configured or engine)


def templates_path():
    return os.environ.get("SCRIPTSENTRY_NUCLEI_TEMPLATES", str(Path.home() / "nuclei-templates"))


def engine_health():
    import importlib.util
    health = {"native": {"available": True, "status": "ready"}}
    for engine in ("nmap", "nuclei"):
        binary = binary_path(engine)
        ready = bool(binary) and os.name == "posix"
        reason = "" if ready else "Install binary on a POSIX host; see docs/ENGINES.md"
        if engine == "nuclei" and ready:
            if importlib.util.find_spec("yaml") is None:
                ready, reason = False, 'Install scriptsentry[engines] (PyYAML)'
            elif not Path(templates_path()).is_dir():
                ready, reason = False, "Install templates; see docs/ENGINES.md"
        health[engine] = {"available": ready, "status": "ready" if ready else "unavailable",
                          "reason": reason}
    return health


def _finding(engine, fid, title, severity, evidence, *, phase, **extra):
    return {"id": fid, "title": title, "severity": severity, "confidence": "medium",
            "evidence": evidence, "remediation": "Verify the observation before remediation.",
            "phase": phase, "engine": engine, "cwe": "", "owasp": "", **extra}


def parse_nmap(text, scope):
    # Nmap emits a harmless DOCTYPE, but entity declarations are never needed.
    if "<!ENTITY" in text.upper():
        raise ValueError("Nmap XML contains entity declarations")
    root = ET.fromstring(text)
    if root.tag != "nmaprun":
        raise ValueError("Not Nmap XML")
    ports, findings = [], []
    hosts = root.findall("host")
    if not hosts:
        raise ValueError("Nmap returned no host; coverage is unknown")
    for host in hosts:
        if host.get("timedout") == "true":
            raise ValueError("Nmap host timeout; port coverage is incomplete")
        addresses = {a.get("addr") for a in host.findall("address")}
        if scope["ips"][0] not in addresses:
            raise ValueError("Nmap returned an out-of-scope host")
        for node in host.findall("./ports/port"):
            state = node.find("state")
            if state is None or state.get("state") != "open" or node.get("protocol") != "tcp":
                continue
            port = int(node.get("portid", "0"))
            if not 1 <= port <= 65535:
                raise ValueError("Invalid Nmap port")
            service = node.find("service")
            attrs = dict(service.attrib) if service is not None else {}
            detail = {"port": port, "protocol": "tcp", "service": attrs.get("name", "unknown"),
                      "product": attrs.get("product", ""), "version": attrs.get("version", ""),
                      "extrainfo": attrs.get("extrainfo", ""),
                      "cpe": [c.text for c in service.findall("cpe") if c.text] if service is not None else []}
            ports.append(detail)
            # A service being open is inventory, NOT proof of a vulnerability.
            findings.append(_finding("nmap", "nmap_open_port",
                f"Open port {port}/tcp ({detail['service']})", "INFO",
                json.dumps(detail, sort_keys=True), phase="recon", confidence="high",
                location=f"tcp://{'[' + scope['ips'][0] + ']' if ':' in scope['ips'][0] else scope['ips'][0]}:{port}",
                remediation="Confirm this service is intended and access is appropriately restricted."))
    finished = root.find("./runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise ValueError("Nmap did not report a successful completed scan")
    return {"open": ports, "version": root.get("version", ""),
            "finished": dict(finished.attrib)}, findings


def _ids(value, prefix):
    values = value if isinstance(value, list) else [value]
    return [str(v).upper() for v in values if re.fullmatch(prefix, str(v), re.I)]


def parse_nuclei(text, scope):
    from urllib.parse import urlsplit
    findings, malformed = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            if not isinstance(item, dict) or item.get("type") != "http":
                raise ValueError("Not an HTTP match")
            info = item.get("info") or {}
            if not isinstance(info, dict):
                raise ValueError("Invalid info")
            location = str(item.get("matched-at") or item.get("host") or "")
            parsed = urlsplit(location)
            from core.engine_scope import canonical_host
            if (parsed.scheme != scope["scheme"] or canonical_host(parsed.hostname) != scope["host"]
                    or (parsed.port or (443 if parsed.scheme == "https" else 80)) != scope["port"]
                    or parsed.username or parsed.password):
                raise ValueError("Out-of-scope match")
            template_id = str(item.get("template-id") or "")
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,200}", template_id):
                raise ValueError("Invalid template ID")
            severity = str(info.get("severity", "info")).upper()
            if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                severity = "INFO"
            classification = info.get("classification") or {}
            if not isinstance(classification, dict):
                classification = {}
            cves = _ids(classification.get("cve-id"), r"CVE-\d{4}-\d{4,}")
            cwes = _ids(classification.get("cwe-id"), r"CWE-\d+")
            evidence = json.dumps({"matched_at": location,
                "matcher_name": item.get("matcher-name", ""),
                "extracted_results": item.get("extracted-results", []),
                "template_id": template_id}, ensure_ascii=False)[:8000]
            findings.append(_finding("nuclei", f"nuclei:{template_id}",
                str(info.get("name") or template_id)[:500], severity, evidence,
                phase="vuln", template_id=template_id, location=location,
                matcher_name=str(item.get("matcher-name") or ""),
                cwe=" ".join(cwes), cve=cves, references=info.get("reference", []),
                remediation=str(info.get("remediation") or
                    "Reproduce the template match and consult its references; a match is not proof of exploitation.")[:4000]))
        except (ValueError, TypeError, AttributeError):
            malformed += 1
    return findings, malformed


def _argv_nmap(binary, scope, profile, rate):
    ports = NMAP_PORTS[profile]
    argv = [binary, "-n", "-Pn", "-sT", "-sV", "--version-light", "--open",
            "--max-retries", "1", "--host-timeout", f"{ENGINE_BUDGETS[profile]}s",
            "--max-rate", str(rate), "-oX", "-"]
    argv += ["-p", "1-65535"] if ports == 65535 else ["--top-ports", str(ports)]
    if ipaddress.ip_address(scope["ips"][0]).version == 6:
        argv.append("-6")
    return [*argv, scope["ips"][0]]


def _argv_nuclei(binary, scope, staged, proxy, rate):
    # No code, headless, unsafe raw HTTP, workflow, OAST or arbitrary CLI passthrough.
    return [binary, "-u", scope["url"], "-t", staged, "-jsonl", "-silent", "-nc",
            "-duc", "-ni", "-dr", "-pt", "http", "-etags", "dos,fuzz,bruteforce,oast",
            "-proxy", proxy, "-pi", "-rl", str(math.floor(rate)),
            "-c", "4", "-bs", "1", "-timeout", "10", "-retries", "0"]


def run_engine(engine, target, *, profile="balanced", cancel_check=None, rps=None):
    """Return (engine detail, findings). Failure always yields a coverage warning.

    Adapters augment native coverage; an unavailable engine never masquerades as
    a clean external scan. No installs or template updates occur inside a scan.
    """
    if engine not in ("nmap", "nuclei") or profile not in ENGINE_BUDGETS:
        raise ValueError("Unsupported engine or profile")
    detail = {"engine": engine, "status": "unavailable", "findings": 0,
              "limitations": (["TCP connect only; no NSE, UDP, SYN or OS detection",
                                "First validated IP only; host timeout may limit coverage"] if engine == "nmap" else
                               ["Screened structured HTTP templates only; no raw HTTP, code, browser, network or OAST",
                                "Exact origin only; out-of-scope traffic blocked; no proof of exploitability"])}
    findings = []
    try:
        if cancel_check and cancel_check():
            raise RuntimeError("Scan canceled")
        scope = pin_target(target)
        detail["scope"] = scope
        binary = binary_path(engine)
        if not binary or os.name != "posix":
            detail["reason"] = "Binary unavailable on POSIX PATH; native coverage retained. See docs/ENGINES.md"
            return detail, []
        rate = min(1000.0, float(rps)) if rps and rps > 0 else 50.0
        if not math.isfinite(rate) or rate <= 0:
            raise ValueError("Engine rate must be finite and positive")
        with tempfile.TemporaryDirectory(prefix=f"scriptsentry-{engine}-") as work:
            env = engine_environment(work)
            proxy = None
            if engine == "nmap":
                argv = _argv_nmap(binary, scope, profile, rate)
                detail["ports_requested"] = NMAP_PORTS[profile]
                result = run_process(argv, timeout=ENGINE_BUDGETS[profile] + 5,
                                     cancel_check=cancel_check, env=env, cwd=work)
            else:
                if rate < 1:
                    raise ValueError("Nuclei supports integer requests/sec here; use rps >= 1 or native-only for sub-1 pacing")
                version = run_process([binary, "-version"], timeout=5,
                                      cancel_check=cancel_check, env=env, cwd=work, max_output=8192)
                if version.status == "canceled":
                    raise RuntimeError("Scan canceled")
                detail["version"] = (version.stdout + version.stderr).strip()[:1000]
                staged = str(Path(work) / "templates")
                detail["template_snapshot"] = stage_templates(templates_path(), staged, cancel_check)
                validation = run_process(
                    [binary, "-validate", "-t", staged, "-duc", "-ni", "-nc", "-pt", "http"],
                    timeout=min(30, ENGINE_BUDGETS[profile]), cancel_check=cancel_check,
                    env=env, cwd=work, max_output=1024 * 1024)
                if validation.status == "canceled":
                    raise RuntimeError("Scan canceled")
                detail["validation"] = {"status": validation.status,
                    "diagnostics": (validation.stdout + validation.stderr)[-4000:]}
                if validation.status != "complete":
                    raise ValueError("Nuclei template validation did not complete successfully")
                with ScopeProxy(scope, cancel_check) as proxy:
                    argv = _argv_nuclei(binary, scope, staged, proxy.url, rate)
                    result = run_process(argv, timeout=ENGINE_BUDGETS[profile],
                                         cancel_check=cancel_check, env=env, cwd=work)
                detail["proxy"] = {"connections": proxy.connections, "blocked": proxy.blocked,
                                   "upstream_connected": proxy.upstream_connected}
            detail["rate_limit"] = {"value": (math.floor(rate) if engine == "nuclei" else rate),
                                    "unit": "requests/sec" if engine == "nuclei" else "packets/sec",
                                    "note": "Engine-specific bound; not an aggregate native+external budget"}
            detail.update(status=result.status, returncode=result.returncode,
                          diagnostics=result.stderr[-4000:])
            # Raw bounded engine output is kept in the evidence archive/JSON.
            detail["raw_output"] = result.stdout
            if result.status == "canceled":
                raise RuntimeError("Scan canceled")
            if engine == "nmap" and result.status == "complete":
                detail["result"], findings = parse_nmap(result.stdout, scope)
            elif engine == "nuclei":
                findings, invalid = parse_nuclei(result.stdout, scope)
                detail["invalid_records"] = invalid
                if not proxy.upstream_connected:
                    detail["status"] = "partial"
                    detail["reason"] = "No upstream connection succeeded; target coverage is unverified"
                if invalid or (proxy and proxy.blocked):
                    detail["status"] = "partial"
                    detail["reason"] = "Invalid output records or out-of-scope template traffic rejected"
                if result.status != "complete":
                    detail["status"] = result.status
                    detail["reason"] = "Engine stopped early; retained matches are partial coverage"
            if detail["status"] != "complete":
                detail.setdefault("reason", "Engine did not complete; native coverage retained")
            detail["findings"] = len(findings)
    except (ValueError, OSError, ET.ParseError) as exc:
        detail.update(status="blocked" if "metadata" in str(exc).lower() else "error",
                      reason=str(exc)[:1000])
    return detail, findings
