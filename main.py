#!/usr/bin/env python3
"""ScriptSentry command-line entry point.

The CLI and web server intentionally share ``core.analyzer_service``.  Keeping
one scan lifecycle prevents the CLI from silently having different discovery,
source-map, taint, runtime, or deduplication behavior than the dashboard.

Targets may be public http(s) URLs *or* local paths: ``.js`` files and
directories (walked for JavaScript, skipping ``node_modules`` and VCS dirs).
Local targets go through the same ``analyze_files`` pipeline the dashboard
uses for uploads, so a CLI scan and a dashboard scan of the same code agree.

``--fail-on <severity>`` makes the process exit 1 when any *actionable*
finding (not an observation) is at or above that severity -- the hook CI
pipelines gate on. ``--baseline FILE`` narrows that gate to findings that are
*new or worsened* since an accepted snapshot (written by ``--save-baseline``
and typically committed), and ``--output`` chooses the report directory.
"""
import argparse
import os
import sys
import time

from config import DEFAULT_PROFILE, REPORT_FORMATS, SCAN_MAX_WORKERS, SCAN_PROFILES
from core.analyzer_service import analyze_files, analyze_url
from core.analysis_model import SEVERITY_RANK
from core.reporter import (
    generate_json_report,
    generate_csv_report,
    generate_html_report,
    generate_report,
    generate_sarif_report,
)
from ai.llm_engine import build_ai_summary

OUTPUT_DIR = "output"

# JavaScript-ish extensions collected when a directory target is given.
LOCAL_JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
# Directories never worth scanning: vendored code and tooling noise.
LOCAL_SKIP_DIRS = {"node_modules", ".git", ".hg", ".svn", "__pycache__", ".scriptsentry"}
# One build folder can hold thousands of chunks; beyond this the scan is
# almost certainly pointed at the wrong directory (node_modules is skipped,
# so a legit frontend build stays far under the cap).
LOCAL_MAX_FILES = 1000


def _save(path, content):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="" if path.endswith(".csv") else None) as handle:
        handle.write(content)


def save_openapi(results, metadata=None, output_dir=None):
    from core.reporter import generate_openapi_report
    path = os.path.join(output_dir or OUTPUT_DIR, "api-surface.openapi.json")
    _save(path, generate_openapi_report(results, metadata=metadata))
    print(f"  OpenAPI surface: {path}")


def save_json(results, ai_summary=None, metadata=None, output_dir=None, triage=None):
    # generate_json_report returns the serialized JSON document itself.
    # json.dumps()-ing it again would double-encode the report on disk
    # (a JSON string containing JSON) -- the report file must be the
    # document, directly loadable.
    content = generate_json_report(results, ai_summary=ai_summary, metadata=metadata,
                                   triage=triage)
    path = os.path.join(output_dir or OUTPUT_DIR, "report.json")
    _save(path, content)
    print(f"[+] JSON report saved: {path}")


def is_url(target):
    return str(target).startswith(("http://", "https://"))


def collect_local_files(paths, max_files=LOCAL_MAX_FILES):
    """Expand local targets into ``{"filename", "code"}`` documents.

    A path may be a single file or a directory (walked for JavaScript-ish
    extensions, skipping vendored and VCS directories). Returns the document
    list plus the list of *rejected* paths (missing or unreadable) so the
    caller can fail loudly instead of silently scanning nothing.
    """
    files = []
    errors = []
    for raw in paths:
        path = os.path.abspath(os.path.expanduser(str(raw)))
        if os.path.isfile(path):
            candidates = [path]
            base_dir = os.path.dirname(path)
        elif os.path.isdir(path):
            candidates = []
            base_dir = path
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if d not in LOCAL_SKIP_DIRS)
                for name in sorted(names):
                    if os.path.splitext(name)[1].lower() in LOCAL_JS_EXTENSIONS:
                        candidates.append(os.path.join(root, name))
                if len(candidates) >= max_files:
                    break
            if not candidates:
                errors.append(f"{raw}: no JavaScript files found under this directory")
                continue
        else:
            errors.append(f"{raw}: no such file or directory")
            continue
        for candidate in candidates[: max(0, max_files - len(files))]:
            try:
                with open(candidate, encoding="utf-8", errors="replace") as handle:
                    code = handle.read()
            except OSError as exc:
                errors.append(f"{candidate}: cannot read ({exc.strerror or exc})")
                continue
            if not code.strip():
                continue
            # Report names relative to the target they came from, so a file
            # target shows "app.js" and a directory target shows "src/a.js".
            files.append({"filename": os.path.relpath(candidate, base_dir), "code": code})
        if len(files) >= max_files:
            print(f"[!] Local file cap reached ({max_files}); later targets skipped.", file=sys.stderr)
            break
    return files, errors


def worst_actionable_severity(results):
    """(rank, count) of the worst non-observation finding across all files.

    Observations (informational behavioural notes) never fail a build: only
    findings a human must triage do.
    """
    worst_rank, count = -1, 0
    for value in results.values():
        if not isinstance(value, dict):
            continue
        for finding in value.get("findings") or []:
            if not isinstance(finding, dict) or finding.get("observation"):
                continue
            rank = SEVERITY_RANK.get(str(finding.get("severity", "")).upper(), -1)
            if rank < 0:
                continue
            if rank > worst_rank:
                worst_rank, count = rank, 1
            elif rank == worst_rank:
                count += 1
    return worst_rank, count


def count_actionable(results):
    """Number of actionable findings (observations excluded) across all files."""
    total = 0
    for value in results.values():
        if isinstance(value, dict):
            total += sum(1 for finding in value.get("findings") or []
                         if isinstance(finding, dict) and not finding.get("observation"))
    return total


# Watch mode's floor: a tight interval turns the machine into a scanner, not
# a monitor (each cycle re-downloads and re-analyzes every target).
MIN_WATCH_INTERVAL = 10.0

_VERDICT_MARKS = {
    "new": "+ new", "worsened": "! worse", "improved": "- improved",
    "persisted": "= still there", "resolved": "x no longer detected",
}


def _watch_rows(results):
    """Results -> history-identity rows (same fingerprint as diff/baseline)."""
    from core.history import _finding_rows
    return [dict(row, fingerprint=fp) for fp, row in _finding_rows(results)]


def watch_cycle_diff(previous, current):
    """Per-finding revalidation between two watch cycles (pure, testable)."""
    from core.revalidation import revalidate_rows
    return revalidate_rows(_watch_rows(previous), _watch_rows(current))


def gate_failure(results, baseline, fail_on):
    """Evaluate the --fail-on gate; (None, None) when it passes.

    Shared by the single-run path and watch mode so the two can never drift:
    with a baseline, only new/worsened actionable findings count; without
    one, every actionable finding does. Observations never gate.
    """
    if fail_on == "none":
        return None, None
    gate_results = results
    if baseline is not None:
        from core.baseline import gate_view
        gate_results, _stats = gate_view(results, baseline)
    threshold = SEVERITY_RANK[fail_on.upper()]
    worst_rank, count = worst_actionable_severity(gate_results)
    if worst_rank >= threshold and count > 0:
        severity_name = next(name for name, rank in SEVERITY_RANK.items() if rank == worst_rank)
        return 1, (f"[!] FAIL: {count} actionable finding(s) at {severity_name} "
                   f"(threshold: {fail_on.upper()})")
    return None, None


def watch_loop(args, run_kwargs):
    """Re-scan the target(s) on an interval and report what changed.

    Each cycle is a full scan through the same pipeline; the between-cycles
    comparison uses the engine's line-independent finding fingerprint (the
    same identity as the history diff and baselines), so a re-formatted file
    is "still there", not "new + resolved". With ``--fail-on``, the first
    failing cycle exits 1 — watch mode is monitoring, and a gate that keeps
    running after turning red is a gate nobody watches.
    """
    interval = max(MIN_WATCH_INTERVAL, float(args.watch or MIN_WATCH_INTERVAL))
    baseline = None
    if args.baseline:
        from core.baseline import load_baseline
        try:
            baseline, warnings = load_baseline(args.baseline)
        except ValueError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2
        for warning in warnings:
            print(f"[!] {warning}", file=sys.stderr)
    print(f"[watch] re-scanning {len(args.targets)} target(s) every {int(interval)}s — Ctrl+C to stop")
    previous = None
    cycle = 0
    try:
        while True:
            cycle += 1
            try:
                results = run(**run_kwargs)
            except ValueError as exc:
                print(f"[!] {exc}", file=sys.stderr)
                return 2
            stamp = time.strftime("%H:%M:%S")
            print(f"[watch {stamp}] cycle {cycle}: {count_actionable(results)} actionable finding(s)")
            if previous is not None:
                diff = watch_cycle_diff(previous, results)
                interesting = [v for v in (diff.get("verdicts") or [])
                               if v.get("verdict") in ("new", "worsened", "improved", "resolved")]
                if not interesting:
                    print("    (no changes since the previous cycle)")
                for verdict in interesting:
                    mark = _VERDICT_MARKS.get(verdict["verdict"], "?")
                    where = f" ({verdict['file']})" if verdict.get("file") else ""
                    change = f" [{verdict['change']}]" if verdict.get("change") else ""
                    print(f"    {mark}: {verdict['title']}{where}{change}")
                for line in (diff.get("summary_lines") or [])[:1]:
                    print(f"    {line}")
            if args.save_baseline:
                from core.baseline import write_baseline
                write_baseline(results, args.save_baseline)
            code, message = gate_failure(results, baseline, args.fail_on)
            if message:
                print(message + " — stopping the watch", file=sys.stderr)
            if code:
                return code
            previous = results
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[watch] stopped.")
        return 0


def _warn_fallback_mode():
    """Announce reduced-depth scans: the CLI must not degrade silently.

    Same message the dashboard banner and server startup print, so every
    surface names the concrete cost (capped confidence, missed flows) and
    the fix.
    """
    from core.js_parser import parser_status
    status = parser_status()
    if status.get("available"):
        return
    print(
        f"[!] AST parser unavailable — running in {status.get('mode', 'regex_fallback')} mode. "
        "Source-to-sink flows are capped at 'medium' confidence and some are missed entirely. "
        f"Install it for full analysis: {status.get('install_hint', 'pip install esprima')}",
        file=sys.stderr,
    )


def run(targets, max_depth=5, timeout=15, profile=DEFAULT_PROFILE, output_formats=None,
        ai_provider="disabled", model=None, ollama_url=None, openai_base_url=None,
        api_key=None, max_workers=SCAN_MAX_WORKERS, output_dir=None, progress=lambda **e: None,
        quiet=False, apply_triage=False):
    """Analyze URLs and/or local paths; write reports; return the results.

    ``output_dir`` defaults to ``output``. Returns the merged results dict
    (consumed by tests and by ``--fail-on`` in :func:`main`). ``quiet``
    suppresses the full text report on stdout (used by watch mode, which
    prints per-cycle summaries instead).
    """
    targets = [t for t in (targets or []) if str(t).strip()]
    if not targets:
        raise ValueError("At least one target (URL or local path) is required")
    out = output_dir or OUTPUT_DIR
    _warn_fallback_mode()
    profile_cfg = SCAN_PROFILES.get(profile, SCAN_PROFILES[DEFAULT_PROFILE])
    urls = [t for t in targets if is_url(t)]
    local_paths = [t for t in targets if not is_url(t)]

    results = {}
    target_errors = []

    if local_paths:
        files, errors = collect_local_files(local_paths)
        for error in errors:
            print(f"[!] {error}", file=sys.stderr)
        target_errors.extend(errors)
        if not files and not urls:
            raise ValueError("No readable local JavaScript files in the given target(s)")
        if files:
            print(f"[+] Analyzing {len(files)} local file(s)")
            current = analyze_files(files, progress_callback=progress, trusted_names=True)
            for key, value in current.items():
                if str(key).startswith("__"):
                    results[key] = value
                else:
                    results[key] = value
            if urls:
                print("[+] Analyzing URL target(s) too; local results kept")

    for url in urls:
        print(f"[+] Analyzing {url}")
        try:
            current = analyze_url(
                url,
                max_depth=max_depth,
                timeout=timeout,
                max_files=profile_cfg["max_files"],
                max_workers=max_workers,
                progress_callback=progress,
            )
        except Exception as exc:  # noqa: BLE001 - one dead URL must not kill the scan
            print(f"[!] Target failed: {url} ({exc})", file=sys.stderr)
            target_errors.append(f"{url}: {exc}")
            continue
        # Preserve global runtime/summary blocks from the last target and keep
        # each target's files distinct by URL-scoped artifact path.
        for key, value in current.items():
            if str(key).startswith("__"):
                results[key] = value
            else:
                results[f"{url} :: {key}"] = value

    if target_errors and not any(True for k in results if not str(k).startswith("__")):
        raise ValueError("Every target failed: " + "; ".join(target_errors[:3]))

    mode = "url" if urls and not local_paths else ("files" if local_paths and not urls else "mixed")
    metadata = {"mode": mode, "source": ", ".join(str(t) for t in targets), "profile": profile}
    ai_summary = None
    if ai_provider != "disabled":
        files = {key: value for key, value in results.items() if not str(key).startswith("__")}
        ai_summary = build_ai_summary(
            files,
            provider=ai_provider,
            model=model,
            ollama_url=ollama_url,
            openai_base_url=openai_base_url,
            api_key=api_key,
        )

    formats = output_formats or ["all"]
    # --triage: the machine's server-side triage decisions annotate the
    # written reports (CSV column, SARIF suppressions, plain-language
    # markers). Opt-in: a report is hermetic by default.
    triage = None
    if apply_triage:
        from core.triage import triage_map
        triage = triage_map() or None
    if "all" in formats or "txt" in formats:
        _save(os.path.join(out, "report.txt"),
              generate_report(results, ai_summary=ai_summary, metadata=metadata, triage=triage))
    if "all" in formats or "json" in formats:
        save_json(results, ai_summary=ai_summary, metadata=metadata, output_dir=out, triage=triage)
    if "all" in formats or "openapi" in formats:
        save_openapi(results, metadata=metadata, output_dir=out)
    if "all" in formats or "html" in formats:
        _save(os.path.join(out, "report.html"),
              generate_html_report(results, ai_summary=ai_summary, metadata=metadata, triage=triage))
    if "all" in formats or "csv" in formats:
        _save(os.path.join(out, "report.csv"),
              generate_csv_report(results, ai_summary=ai_summary, metadata=metadata, triage=triage))
    if "all" in formats or "sarif" in formats:
        _save(os.path.join(out, "report.sarif"),
              generate_sarif_report(results, ai_summary=ai_summary, metadata=metadata, triage=triage))
    if not quiet:
        print(generate_report(results, ai_summary=ai_summary, metadata=metadata))
    return results


def build_parser():
    """Argument parser for the CLI (separated for tests)."""
    parser = argparse.ArgumentParser(
        description="Inventory and analyze JavaScript behavior and security signals",
        epilog="Targets may be public http(s) URLs or local .js files/directories. "
               "Examples: main.py https://example.com | main.py ./dist bundle.js --fail-on high")
    parser.add_argument("--serve", action="store_true", help="Launch the visual web dashboard")
    parser.add_argument("--vapt", action="store_true",
                        help="Run a VAPT assessment (recon + web vulns + fuzzing + JS) "
                             "against a URL and write a consolidated report. Combine with "
                             "--scan-type, --profile and --format.")
    parser.add_argument("--scan-type", default="full",
                        choices=["full", "recon", "vuln", "fuzz", "js"],
                        help="VAPT scan type (default: full). 'js' is the JS-only engine.")
    parser.add_argument("--engines", default="native", metavar="LIST",
                        help="VAPT engines: native,nmap,nuclei (comma-separated). External engines "
                             "are opt-in and augment native checks; see docs/ENGINES.md.")
    parser.add_argument("--auth-file", metavar="FILE", default=None,
                        help="VAPT authentication JSON (owner-only permissions). Bearer/Cookie "
                             "credentials, protected verify_path and literal marker. Native "
                             "HTTP phases only; see docs/AUTHENTICATED_SCANS.md.")
    parser.add_argument("--no-private-block", action="store_true",
                        help="With --vapt, allow private/reserved targets for this run "
                             "(lab use only; equivalent to SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1)")
    parser.add_argument("--rps", type=float, default=None, metavar="N",
                        help="With --vapt, cap requests per second per host (e.g. --rps 2). "
                             "Default: unpaced. Use this before pointing a scan at a "
                             "production host you do not want to overload.")
    parser.add_argument("--delay-ms", type=int, default=None, metavar="MS",
                        help="With --vapt, minimum milliseconds between requests per host. "
                             "Wins over --rps when both are given.")
    parser.add_argument("--host", default=os.environ.get("SCRIPTSENTRY_HOST", "127.0.0.1"),
                        help="Dashboard bind address (loopback by default)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    parser.add_argument("targets", nargs="*",
                        help="Public http(s) target URLs and/or local .js files or directories")
    parser.add_argument("--max-depth", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--workers", type=int, default=SCAN_MAX_WORKERS)
    parser.add_argument("--profile", choices=sorted(SCAN_PROFILES), default=DEFAULT_PROFILE)
    parser.add_argument("--format", choices=list(REPORT_FORMATS) + ["all"], default="all", nargs="+", metavar="FMT",
                        help="Report format(s) to write: txt json html csv sarif openapi, or 'all' "
                             "(repeat or space-separate for several: --format sarif txt)")
    parser.add_argument("--evidence", nargs="?", const="", default=None, metavar="DIR",
                        help="With --vapt, also archive the raw phase evidence "
                             "(response headers, port banners, fuzz hits) so a finding "
                             "can be checked without re-fetching the target. Optional "
                             "DIR (default: <output>/evidence).")
    parser.add_argument("--output", default=OUTPUT_DIR, metavar="DIR",
                        help=f"Directory for report files (default: {OUTPUT_DIR}/)")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="none",
                        help="Exit with code 1 when any actionable finding (observations excluded) "
                        "is at or above this severity. 'none' (the default) always exits 0 -- "
                        "the hook CI pipelines gate on.")
    parser.add_argument("--baseline", metavar="FILE", default=None,
                        help="Gate on what is NEW: with --fail-on, only findings that are new or "
                        "worsened since this baseline file count against the exit code. A missing "
                        "file behaves like an empty baseline (everything counts as new).")
    parser.add_argument("--save-baseline", metavar="FILE", default=None,
                        help="Write this scan's finding fingerprints to FILE as a baseline for "
                        "later --baseline runs (typically committed to the repo; updating it is "
                        "a visible, reviewable act)")
    parser.add_argument("--triage", action="store_true",
                        help="Annotate the written reports with this machine's saved triage "
                        "decisions (CSV triage columns, SARIF suppressions for false positives, "
                        "report markers). Off by default: a report is hermetic unless you ask.")
    parser.add_argument("--watch", type=float, default=None, metavar="SECONDS",
                        help="Watch mode: re-scan the target(s) every SECONDS seconds (minimum "
                        "10) and print what changed between cycles -- new, worse, improved and "
                        "no-longer-detected findings, identified line-independently. Ctrl+C "
                        "stops (exit 0); with --fail-on, the first failing cycle exits 1.")
    parser.add_argument("--ai", choices=["disabled", "ollama", "openai"], default="disabled",
                        help="Executive summary mode. 'ollama'/'openai' call LOCAL "
                             "model servers (code never leaves your machine): "
                             "Ollama, or any OpenAI-compatible server such as LM "
                             "Studio or llama.cpp. Falls back to the built-in "
                             "rule-based summary when the server is offline. "
                             "Hosted cloud providers remain unsupported on "
                             "purpose: sending scanned code to a third party "
                             "would break the privacy-first design.")
    parser.add_argument("--ollama-url", default="http://localhost:11434",
                        help="Local Ollama server base URL (used with --ai ollama)")
    parser.add_argument("--openai-base-url", default=None,
                        help="OpenAI-compatible LOCAL server base URL for --ai openai "
                             "(default: http://localhost:1234/v1, i.e. LM Studio)")
    parser.add_argument("--api-key", default=None,
                        help="Optional bearer token for --ai openai servers that require one")
    parser.add_argument("--model", default=None,
                        help="Model name for --ai ollama/--ai openai (default: llama3.2)")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.serve:
        import server
        srv = server.make_server(host=args.host, port=args.port)
        print(f"ScriptSentry dashboard listening on http://{args.host}:{args.port}")
        print(f"Engine pairing token: {server.API_TOKEN}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down.")
        finally:
            srv.server_close()
        return 0

    if args.vapt:
        if not args.targets:
            parser.error("--vapt needs exactly one target URL or IP")
        if len(args.targets) > 1:
            parser.error("--vapt scans one target per run; pass a single URL or IP")
        return _run_vapt_cli(args)

    if not args.targets:
        parser.error("provide at least one target (URL or local path) or use --serve")
    run_kwargs = dict(
        targets=args.targets,
        max_depth=max(1, min(args.max_depth, 10)),
        timeout=max(2, min(args.timeout, 60)),
        profile=args.profile,
        output_formats=["all"] if "all" in args.format else list(args.format),
        ai_provider=args.ai,
        model=args.model,
        ollama_url=args.ollama_url,
        openai_base_url=args.openai_base_url,
        api_key=args.api_key,
        max_workers=max(1, min(args.workers, 32)),
        output_dir=args.output,
        progress=lambda **event: print(
            f"    [{event.get('phase', 'scan')}] {event.get('message', '')}", flush=True
        ),
        apply_triage=args.triage,
    )

    if args.watch:
        # Watch mode: cycles print one summary line + what changed, not a
        # full report each time (files are still written to --output).
        run_kwargs["quiet"] = True
        run_kwargs["progress"] = lambda **event: None
        return watch_loop(args, run_kwargs)

    try:
        results = run(**run_kwargs)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    # The baseline must be captured BEFORE --save-baseline can overwrite the
    # same file: a run is always judged against the baseline as it existed at
    # the start, never against a snapshot of its own results.
    baseline = None
    if args.baseline:
        from core.baseline import load_baseline
        try:
            baseline, baseline_warnings = load_baseline(args.baseline)
        except ValueError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 2
        for warning in baseline_warnings:
            print(f"[!] {warning}", file=sys.stderr)

    if args.save_baseline:
        from core.baseline import write_baseline
        try:
            saved = write_baseline(results, args.save_baseline)
        except OSError as exc:
            print(f"[!] Cannot write baseline file {args.save_baseline}: {exc}", file=sys.stderr)
            return 2
        print(f"[+] Baseline saved: {args.save_baseline} ({saved} finding(s))")

    if baseline is not None:
        from core.baseline import gate_view
        _gate_view, stats = gate_view(results, baseline)
        print(f"[baseline] {stats['known']} known finding(s) excluded from the gate; "
              f"{stats['new']} new, {stats['worsened']} worsened "
              f"(baseline: {args.baseline})")

    code, message = gate_failure(results, baseline, args.fail_on)
    if message:
        print(message + (" since the baseline" if args.baseline else ""), file=sys.stderr)
    return code or 0


def _run_vapt_cli(args):
    """``--vapt``: one synchronous assessment, console progress, files written.

    Exit codes mirror the analyzer CLI: 0 clean, 1 gate failure, 2 bad input.
    """
    from core.vapt_report import render_csv, render_html, render_json, render_txt
    from core.vapt_service import run_vapt
    from core.version import __version__

    # `--profile` is shared with the JS analyzer, which also has "strict".
    # Accepting strict here would silently fall back to balanced pacing and a
    # 20-port scan -- a "stricter" scan that is actually weaker. The API has
    # always rejected it; the CLI did not.
    from config import VAPT_PROFILES
    if args.profile not in VAPT_PROFILES:
        print(f"[!] --profile {args.profile!r} is a JS-analyzer profile; "
              f"--vapt supports: {', '.join(VAPT_PROFILES)}", file=sys.stderr)
        return 2

    if args.no_private_block:
        os.environ["SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS"] = "1"
    # Pacing travels through the same env the crawler already reads, so the CLI
    # and the dashboard cannot drift into two different limiter implementations.
    if args.delay_ms is not None:
        os.environ["SCRIPTSENTRY_CRAWL_DELAY_MS"] = str(max(0, args.delay_ms))
    elif args.rps is not None:
        os.environ["SCRIPTSENTRY_RPS"] = str(args.rps)

    target = args.targets[0]
    phase_seen = set()

    def progress(phase, label, percent=None):
        if phase not in phase_seen:
            phase_seen.add(phase)
            print(f"\n[{phase}]", end=" ", flush=True)
        print(".", end="", flush=True)

    try:
        from core.scan_auth import load_auth_file
        auth_config = load_auth_file(args.auth_file) if args.auth_file else None
        report = run_vapt(target, scan_type=args.scan_type, profile=args.profile,
                          progress=progress, engines=args.engines.split(","), auth=auth_config)
    except ValueError as exc:
        print(f"\n[!] {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"\n[!] {exc}", file=sys.stderr)
        return 2
    print()

    print(f"[+] {report['target']} — risk {report['risk_score']}/100 ({report['verdict']})")
    if report.get("authentication"):
        check = report["authentication"]
        print(f"    Authentication endpoint: preflight={check['preflight_verified']}, end={check['end_verified']}")
        print("    Verification covers the configured endpoint only, not every route or role.")
    for warning in report.get("coverage_warnings", []):
        print(f"[!] Incomplete coverage — {warning}", file=sys.stderr)
    for name, detail in report.get("engines", {}).items():
        print(f"    Engine {name}: {detail['status']}")
    counts = report["counts"]
    print(f"    {counts.get('critical', 0)} critical · {counts.get('high', 0)} high · "
          f"{counts.get('medium', 0)} medium · {counts.get('low', 0)} low · "
          f"{counts.get('info', 0)} info")
    for finding in report["findings"][:10]:
        print(f"    [{finding['severity']:<8}] {finding['id']} — {finding['title']}")
    if len(report["findings"]) > 10:
        print(f"    … {len(report['findings']) - 10} more finding(s) in the report")

    renderers = {"html": (render_html, "html"), "txt": (render_txt, "txt"),
                 "json": (render_json, "json"), "csv": (render_csv, "csv")}
    # `--format` defaults to "all" for the analyzer CLI; keep that meaning here
    # but note the engine's own "html/txt/json/csv" are the only VAPT exports.
    wanted = [f for f in args.format if f in renderers]
    if "all" in args.format or not wanted:
        wanted = list(renderers)
    output_dir = args.output
    os.makedirs(output_dir, exist_ok=True)
    if args.evidence is not None:
        from core.vapt_evidence import collect, summary
        evidence_dir = args.evidence or os.path.join(output_dir, "evidence")
        manifest = collect(report, evidence_dir)
        report["evidence"] = summary(manifest)
        if manifest.get("written"):
            print(f"[+] Evidence — {manifest['directory']} "
                  f"({len(manifest['phases'])} phase file(s))")
        else:
            # Never fatal: the report is the deliverable, evidence is a bonus.
            print(f"[!] Evidence not written: {manifest.get('error', 'unknown')}",
                  file=sys.stderr)
    written = []
    for fmt in wanted:
        renderer, ext = renderers[fmt]
        path = os.path.join(output_dir, f"vapt-report.{ext}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(renderer(report))
        written.append(path)
    print(f"[+] Report(s) — engine {__version__}: " + ", ".join(written))

    # Reuse the existing gate: severity at/above --fail-on exits 1.
    if args.fail_on != "none":
        code, message = gate_failure(
            {f"__vapt__{i}": {"findings": [f]} for i, f in enumerate(report["findings"])},
            None, args.fail_on)
        if message:
            print(message, file=sys.stderr)
        return code or 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
