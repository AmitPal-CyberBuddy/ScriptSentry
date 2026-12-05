"""VAPT orchestrator — runs recon → vuln → fuzz → JS → report with progress.

Reuses core.jobs for async execution and core.history for persistence.
JS phase delegates to the existing analyzer_service (no rewrite).
"""
from __future__ import annotations

from core import fuzzer, recon, vapt_report, vuln_scanner

SCAN_MODULES = {
    "full": ["recon", "vuln", "fuzz", "js"],
    "recon": ["recon"],
    "vuln": ["recon", "vuln"],
    "fuzz": ["recon", "fuzz"],
    "js": ["js"],
}
#: Share of the run each phase occupies when it is enabled. Rescaled to the
#: modules actually requested, so a recon-only scan still ends at 100% and a
#: full scan passes through the same milestones a reader expects.
PHASE_WEIGHT = {"recon": 20.0, "vuln": 35.0, "fuzz": 25.0, "js": 15.0, "report": 5.0}


def resolve_modules(scan_type: str, modules: list[str] | None) -> list[str]:
    """Explicit modules win, but keep canonical pipeline order."""
    if modules:
        wanted = {m for m in modules if m in ("recon", "vuln", "fuzz", "js")}
        return [m for m in ("recon", "vuln", "fuzz", "js") if m in wanted]
    return list(SCAN_MODULES.get(scan_type, SCAN_MODULES["full"]))


def phase_plan(modules: list[str]) -> dict[str, tuple[float, float]]:
    """Map each enabled phase to its (start%, end%) slice of the progress bar.

    Without this, a phase's internal counter means nothing to the UI: recon
    would sit at 0% for its whole run and then jump. Engines report a 0..1
    fraction inside their phase (``progress(phase, label, fraction)``) and the
    orchestrator maps it into the phase's slice.
    """
    enabled = [m for m in ("recon", "vuln", "fuzz", "js") if m in modules]
    if not enabled:
        return {"report": (0.0, 100.0)}
    total = sum(PHASE_WEIGHT[m] for m in enabled) + PHASE_WEIGHT["report"]
    plan, cursor = {}, 0.0
    for module in enabled:
        span = PHASE_WEIGHT[module] / total * 100.0
        plan[module] = (cursor, cursor + span)
        cursor += span
    plan["report"] = (cursor, 100.0)
    return plan


def _accepts_percent(callback) -> bool:
    """True when a progress callback wants the mapped overall percentage.

    The engines and older embedders were written against ``(phase, message)``;
    the console needs the third value to draw a moving bar. Rather than break
    those callers, the arity is inspected once and the callback is called in
    the shape it declares.
    """
    try:
        import inspect
        parameters = inspect.signature(callback).parameters.values()
    except (TypeError, ValueError):
        return True
    if any(p.kind == p.VAR_POSITIONAL for p in parameters):
        return True
    positional = [p for p in parameters
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    return len(positional) >= 3


def _phase_reporter(progress, plan):
    """Adapt per-phase engine callbacks into a single overall percentage."""
    if not progress:
        return lambda phase, message, fraction=None: None
    wants_percent = _accepts_percent(progress)

    def report(phase, message, fraction=None):
        start, end = plan.get(phase, (0.0, 100.0))
        if not wants_percent:
            progress(phase, message)
            return
        clamped = 0.0 if fraction is None else max(0.0, min(1.0, float(fraction)))
        progress(phase, message, start + (end - start) * clamped)
    return report


def _cancelled(cancel_check) -> bool:
    return bool(cancel_check and cancel_check())


def run_vapt(target: str, scan_type: str = "full", profile: str = "balanced",
             modules: list[str] | None = None, cancel_check=None, progress=None,
             rps: float | None = None) -> dict:
    """Run a VAPT scan synchronously.

    ``progress(phase, label, overall_percent)`` is called before each phase and
    from inside the phase engines, already mapped into the run's single
    progress bar (see :func:`phase_plan`). Raises
    ``RuntimeError("Scan canceled")`` when the cancel event is set between
    phases.
    """
    mods = resolve_modules(scan_type, modules)
    # Resolve the operator's pacing once for the whole scan: an env lookup per
    # request is wasted work, and every phase should obey the same limit. A
    # per-scan `rps` is passed explicitly rather than written into the process
    # environment -- two concurrent jobs must not overwrite each other's limit.
    from core.url_policy import crawl_delay_seconds, rps_to_interval, set_scan_delay
    delay = rps_to_interval(rps) if rps else crawl_delay_seconds()
    set_scan_delay(delay)
    report_progress = _phase_reporter(progress, phase_plan(mods))
    # The limit is thread-pinned for this scan only: leaving it set would apply
    # it to whatever runs next on this thread (another job, or a plain crawl).
    try:
        return _run_vapt_phases(
            target=target, scan_type=scan_type, profile=profile, mods=mods,
            cancel_check=cancel_check, report_progress=report_progress,
            delay=delay, rps=rps,
        )
    finally:
        set_scan_delay(None)


def _run_vapt_phases(*, target, scan_type, profile, mods, cancel_check,
                     report_progress, delay, rps=None):
    """The phase sequence itself, with pacing already resolved."""
    recon_detail = vuln_detail = fuzz_detail = None
    findings: list[dict] = []

    def _say(phase, label):
        report_progress(phase, label, 0.0)

    if "recon" in mods:
        _say("recon", "Recon: DNS, HTTP, TLS, ports…")
        recon_detail, recon_findings = recon.run_recon(
            target, profile=profile, cancel_check=cancel_check, progress=report_progress)
        findings.extend(recon_findings)
        if _cancelled(cancel_check):
            raise RuntimeError("Scan canceled")

    if "vuln" in mods:
        _say("vuln", "Vulnerability scan: headers, CORS, XSS, SQLi…")
        vuln_detail, vuln_findings = vuln_scanner.run_vuln_scan(
            target, profile=profile, cancel_check=cancel_check, progress=report_progress)
        findings.extend(vuln_findings)
        if _cancelled(cancel_check):
            raise RuntimeError("Scan canceled")

    if "fuzz" in mods:
        _say("fuzz", "Fuzzing: directories, parameters, robots/sitemap…")
        fuzz_detail, fuzz_findings = fuzzer.run_fuzz(
            target, profile=profile, cancel_check=cancel_check,
            progress=report_progress, delay=delay)
        findings.extend(fuzz_findings)
        if _cancelled(cancel_check):
            raise RuntimeError("Scan canceled")

    if "js" in mods:
        _say("js", "JS analysis: discovering and analyzing scripts…")
        findings.extend(_run_js_phase(target, profile, cancel_check, report_progress))

    _say("report", "Building consolidated report…")
    report_progress("report", "Building consolidated report…", 0.3)
    report = vapt_report.build_consolidated(
        target=target, scan_type=scan_type, profile=profile,
        recon=recon_detail, vuln=vuln_detail, fuzz=fuzz_detail,
        extra_findings=findings,
    )
    report["modules"] = mods
    # Visible in the report on purpose: "how hard did this scan hit the
    # target?" is a question the operator has to be able to answer.
    report["pacing"] = {"interval_seconds": round(delay, 4),
                        "max_rps": round(1.0 / delay, 2) if delay > 0 else None}
    report_progress("report", "Report ready", 1.0)
    return report


def _run_js_phase(target, profile, cancel_check, progress) -> list[dict]:
    """Delegate to the existing ScriptSentry JS engine and normalize findings."""
    try:
        from core.analyzer_service import analyze_url
        from config import SCAN_PROFILES
        from core.recon import normalize_target

        url = normalize_target(target)
        if not url.startswith(("http://", "https://")):
            return []

        prof = SCAN_PROFILES.get(profile, SCAN_PROFILES["balanced"])
        result = analyze_url(url, max_depth=prof["max_depth"], timeout=prof["timeout"],
                             max_files=prof["max_files"], cancel_check=cancel_check)
    except Exception as exc:  # noqa: BLE001 - JS phase is best-effort
        return [{
            "id": "js_analysis_skipped",
            "title": f"JS analysis could not run: {exc}",
            "severity": "INFO", "confidence": "high", "evidence": str(exc)[:300],
            "remediation": "Ensure the target serves JavaScript and is reachable.",
            "cwe": "", "owasp": "", "phase": "js",
        }]

    out: list[dict] = []
    for doc in (result.get("results") or []):
        source = doc.get("source") or doc.get("url") or doc.get("file") or ""
        for f in (doc.get("findings") or []):
            out.append({
                "id": f.get("id") or f.get("rule") or "js_finding",
                "title": f.get("title") or f.get("message") or "",
                "severity": str(f.get("severity", "MEDIUM")).upper(),
                "confidence": f.get("confidence", "medium"),
                "evidence": f.get("evidence") or f.get("snippet") or source,
                "remediation": f.get("remediation") or f.get("fix") or "",
                "cwe": f.get("cwe", ""), "owasp": f.get("owasp", ""),
                "phase": "js",
            })
    return out
