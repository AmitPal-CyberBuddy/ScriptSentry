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
             rps: float | None = None, engines: list[str] | None = None,
             auth: dict | None = None) -> dict:
    """Run a VAPT scan synchronously.

    ``progress(phase, label, overall_percent)`` is called before each phase and
    from inside the phase engines, already mapped into the run's single
    progress bar (see :func:`phase_plan`). Raises
    ``RuntimeError("Scan canceled")`` when the cancel event is set between
    phases.
    """
    from core.scan_engines import resolve_engines
    selected_engines = resolve_engines(engines)
    mods = resolve_modules(scan_type, modules)
    from core.scan_auth import credential_scope, prepare_auth
    credentials = prepare_auth(target, auth, engines=selected_engines, modules=mods)
    if credentials and progress:
        original_progress = progress
        wants_percent = _accepts_percent(progress)
        def progress(phase, message, percent=None):
            message = credentials.scrub(message)
            if wants_percent:
                original_progress(phase, message, percent)
            else:
                original_progress(phase, message)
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
        with credential_scope(credentials):
            if credentials:
                # Public/login pages must not count as evidence of authentication.
                if credentials.verify(cancel_check=cancel_check, anonymous=True):
                    raise ValueError("Auth verification endpoint also passes anonymously; choose a protected marker")
                if not credentials.verify(cancel_check=cancel_check):
                    raise ValueError("Auth verification failed; no assessment probes were started")
            report = _run_vapt_phases(
                target=target, scan_type=scan_type, profile=profile, mods=mods,
                cancel_check=cancel_check, report_progress=report_progress,
                delay=delay, rps=rps, engines=selected_engines, auth=credentials,
            )
            if credentials:
                verified_end = credentials.verify(cancel_check=cancel_check)
                report["authentication"] = {
                    "mode": "supplied_headers", "origin_scoped": True,
                    "credential_types": [key for key, _ in credentials.headers],
                    "preflight_verified": True, "end_verified": verified_end,
                    "limitations": "Verification applies only to the configured endpoint, not every route or role.",
                    "excluded_checks": ["TRACE/PUT/DELETE method probes", "JS crawling", "Nuclei authentication"],
                }
                if not verified_end:
                    report["engines"]["native"].update(status="partial",
                        reason="Auth verification failed at scan end; session may have expired")
                    report["coverage_warnings"].append("native: auth verification failed at scan end; coverage is partial")
                report = credentials.scrub(report)
                report_progress("report", "Report ready", 1.0)
            return report
    except Exception as exc:
        if credentials:
            # Exception text can contain URLs or response fragments. Do not
            # retain the original chained exception in worker/CLI diagnostics.
            error_type = ValueError if isinstance(exc, ValueError) else RuntimeError
            raise error_type(credentials.scrub(str(exc))) from None
        raise
    finally:
        set_scan_delay(None)


def _run_vapt_phases(*, target, scan_type, profile, mods, cancel_check,
                     report_progress, delay, rps=None, engines=None, auth=None):
    """The phase sequence itself, with pacing already resolved."""
    recon_detail = vuln_detail = fuzz_detail = None
    findings: list[dict] = []
    engine_runs = {"native": {"engine": "native", "status": "complete"}}

    def _say(phase, label):
        report_progress(phase, label, 0.0)

    from core.scan_engines import run_engine

    def external(engine, phase):
        if engine not in (engines or []):
            return
        report_progress(phase, f"Running optional {engine} engine…", 1.0)
        detail, matches = run_engine(engine, target, profile=profile,
            cancel_check=cancel_check, rps=(1.0 / delay if delay > 0 else None))
        engine_runs[engine] = detail
        findings.extend(matches)

    for engine, phase in (("nmap", "recon"), ("nuclei", "vuln")):
        if engine in (engines or []) and phase not in mods:
            engine_runs[engine] = {"engine": engine, "status": "not_applicable",
                                   "reason": f"{phase} module is disabled"}

    if "recon" in mods:
        _say("recon", "Recon: DNS, HTTP, TLS, ports…")
        recon_detail, recon_findings = recon.run_recon(
            target, profile=profile, cancel_check=cancel_check, progress=report_progress)
        findings.extend(recon_findings)
        external("nmap", "recon")
        if _cancelled(cancel_check):
            raise RuntimeError("Scan canceled")

    if "vuln" in mods:
        _say("vuln", "Vulnerability scan: headers, CORS, XSS, SQLi…")
        vuln_detail, vuln_findings = vuln_scanner.run_vuln_scan(
            target, profile=profile, cancel_check=cancel_check, progress=report_progress)
        findings.extend(vuln_findings)
        external("nuclei", "vuln")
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

    for finding in findings:
        finding.setdefault("engine", "native")

    _say("report", "Building consolidated report…")
    report_progress("report", "Building consolidated report…", 0.3)
    if auth:
        recon_detail, vuln_detail, fuzz_detail, findings, engine_runs = auth.scrub(
            [recon_detail, vuln_detail, fuzz_detail, findings, engine_runs])
    report = vapt_report.build_consolidated(
        target=target, scan_type=scan_type, profile=profile,
        recon=recon_detail, vuln=vuln_detail, fuzz=fuzz_detail,
        extra_findings=findings,
    )
    report["modules"] = mods
    report["engines"] = engine_runs
    report["coverage_warnings"] = [
        f"{name}: {detail.get('reason') or detail['status']}"
        for name, detail in engine_runs.items() if detail["status"] != "complete"
    ]
    # Visible in the report on purpose: "how hard did this scan hit the
    # target?" is a question the operator has to be able to answer.
    report["pacing"] = {"interval_seconds": round(delay, 4),
                        "max_rps": round(1.0 / delay, 2) if delay > 0 else None}
    report_progress("report", "Verifying authentication at scan end…" if auth else "Report ready",
                    0.95 if auth else 1.0)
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
