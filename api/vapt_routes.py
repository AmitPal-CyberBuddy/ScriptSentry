"""VAPT API routes: POST /api/vapt/scan, GET /api/vapt/status, GET /api/vapt/result, POST /api/vapt/report.

Reuses core.jobs (async) and core.history (persistence). Auth + origin checks
are enforced by DashboardHandler before dispatch (same as /api/analyze).
"""
from __future__ import annotations

import os
import math
import threading
import time

from core.jobs import jobs
from core.vapt_service import run_vapt
from core.vapt_report import normalize_report, render_csv, render_html, render_json, render_txt


class VaptRoutesMixin:
    """Mixin for DashboardHandler — VAPT endpoints."""

    def _handle_vapt_post(self, parsed, body):
        if parsed.path == "/api/vapt/scan":
            target = str(body.get("target", "")).strip()
            if not target or len(target) > 2048:
                self._send_error_json("Provide a target URL or IP (max 2048 chars)", 400)
                return True
            scan_type = str(body.get("scan_type", "full")).lower()
            if scan_type not in ("full", "recon", "vuln", "fuzz", "js"):
                self._send_error_json("scan_type must be full|recon|vuln|fuzz|js", 400)
                return True
            profile = str(body.get("profile", "balanced")).lower()
            if profile not in ("fast", "balanced", "thorough"):
                self._send_error_json("profile must be fast|balanced|thorough", 400)
                return True
            modules = body.get("modules")
            if modules is not None and not isinstance(modules, list):
                self._send_error_json("modules must be a list", 400)
                return True
            # Per-scan rate limit. Validated here rather than silently ignored:
            # an operator who asks for pacing and does not get it will assume
            # the target is protected when it is not.
            from core.scan_engines import resolve_engines
            try:
                engines = resolve_engines(body.get("engines"))
            except ValueError as exc:
                self._send_error_json(str(exc), 400)
                return True
            auth_config = body.get("auth")
            if auth_config is not None:
                from core.scan_auth import prepare_auth
                from core.vapt_service import resolve_modules
                try:
                    prepare_auth(target, auth_config, engines=engines,
                                 modules=resolve_modules(scan_type, modules))
                except ValueError as exc:
                    self._send_error_json(str(exc), 400)
                    return True
                # Never accept credentials through a remote plaintext dashboard.
                # Trusted TLS termination must strip/replace X-Forwarded-Proto.
                client_is_loopback = self.client_address[0] in ("127.0.0.1", "::1")
                tls_proxy = (os.environ.get("SCRIPTSENTRY_TRUST_TLS_PROXY") == "1"
                             and self.headers.get("X-Forwarded-Proto") == "https")
                if not client_is_loopback and not tls_proxy:
                    self._send_error_json("Authentication submission requires loopback or a trusted HTTPS reverse proxy", 400)
                    return True
            evidence = bool(body.get("evidence", False))
            rps = body.get("rps")
            if rps is not None:
                try:
                    rps = float(rps)
                except (TypeError, ValueError):
                    self._send_error_json("rps must be a number", 400)
                    return True
                if not math.isfinite(rps) or rps < 0 or rps > 1000:
                    self._send_error_json("rps must be between 0 and 1000", 400)
                    return True

            job = jobs.create(mode="vapt", source=target, profile=profile)
            job.scan_type = scan_type
            job.modules = modules
            job.rps = rps if (rps is not None and rps > 0) else None
            job.evidence = evidence

            def _run():
                if not job.start():
                    return
                job.update(phase="recon", message="Starting VAPT scan…", percent=2)
                started = time.time()
                try:
                    def _progress(phase, label, percent=None):
                        # The orchestrator already maps each phase into its
                        # slice of the bar (core.vapt_service.phase_plan), so
                        # this is the overall percentage, not a per-phase one.
                        if job.cancel_event.is_set():
                            raise RuntimeError("Scan canceled")
                        if percent is None:
                            percent = job.percent
                        job.update(phase=phase, message=label,
                                   percent=max(job.percent or 0.0, float(percent)))

                    report = run_vapt(target, scan_type=scan_type, profile=profile,
                                      modules=modules, cancel_check=job.cancel_event.is_set,
                                      progress=_progress, rps=getattr(job, "rps", None),
                                      engines=engines, auth=auth_config)
                    # Archive raw evidence for this scan, if the operator asked
                    # for it. Failure is recorded in the report, never raised:
                    # the findings are the deliverable.
                    if getattr(job, "evidence", False):
                        try:
                            from core.vapt_evidence import collect, summary
                            from core.state import state_dir
                            manifest = collect(
                                report, os.path.join(state_dir(), "evidence", job.id))
                            report["evidence"] = summary(manifest)
                        except Exception as exc:  # noqa: BLE001
                            report["evidence"] = {"error": str(exc)[:200]}
                    # Persist to history (never raise into pipeline)
                    try:
                        from core.history import record_scan
                        record_scan(report, mode="vapt", target=target,
                                    duration_ms=int((time.time() - started) * 1000))
                    except Exception:
                        pass
                    job.update(phase="report", message="Done", percent=100)
                    job.complete(report)
                except Exception as e:
                    if "cancel" in str(e).lower():
                        job.cancel()
                    else:
                        job.fail(e)

            threading.Thread(target=_run, daemon=True).start()
            self._send_json({"ok": True, "job_id": job.id, "job": job.snapshot()})
            return True

        if parsed.path == "/api/vapt/cancel":
            job_id = str(body.get("job_id", "")).strip()
            job = jobs.get(job_id)
            if job is None:
                self._send_error_json("Unknown job_id", 404)
                return True
            jobs.cancel(job_id)
            self._send_json({"ok": True, "job": job.snapshot()})
            return True

        if parsed.path == "/api/vapt/report":
            # The console POSTs the finished payload; ?format= wins, and the
            # body may also carry it so a single JSON call can pick a format.
            fmt = (self._query_param(parsed, "format", "")
                   or str(body.get("format", "html"))).lower()
            payload = body.get("payload") or {}
            report = payload.get("vapt") or payload
            if not isinstance(report, dict):
                self._send_error_json("Provide a completed VAPT payload", 400)
                return True
            report = normalize_report(report)
            if fmt == "html":
                data, ctype, name = render_html(report).encode(), "text/html; charset=utf-8", "scriptsentry-vapt-report.html"
            elif fmt == "txt":
                data, ctype, name = render_txt(report).encode(), "text/plain; charset=utf-8", "scriptsentry-vapt-report.txt"
            elif fmt == "csv":
                data, ctype, name = render_csv(report).encode(), "text/csv; charset=utf-8", "scriptsentry-vapt-report.csv"
            elif fmt == "json":
                data, ctype, name = render_json(report).encode(), "application/json; charset=utf-8", "scriptsentry-vapt-report.json"
            else:
                self._send_error_json("format must be html|txt|json|csv", 400)
                return True
            self._send_download(data, ctype, name)
            return True
        return False

    def _handle_vapt_get(self, parsed):
        # Same gate as the JS analyzer's /api/status and /api/result. The scan
        # POST already required the token, but these two reads did not: an
        # unauthenticated caller could poll job results and pull the full
        # report -- targets, open ports, exposed files -- out of a running
        # engine. The docstring at the top of this module claimed auth was
        # enforced "before dispatch", and for GET it was not.
        if not self._require_api_auth():
            return True
        if parsed.path == "/api/vapt/engines":
            from core.scan_engines import engine_health
            self._send_json({"ok": True, "engines": engine_health()})
            return True
        if parsed.path == "/api/vapt/status":
            job_id = self._query_param(parsed, "job_id", "")
            status = jobs.status(job_id)
            if status is None:
                self._send_error_json("Unknown job_id", 404)
                return True
            self._send_json({"ok": True, "job": status})
            return True
        if parsed.path == "/api/vapt/result":
            job_id = self._query_param(parsed, "job_id", "")
            job = jobs.get(job_id)
            if job is None:
                self._send_error_json("Unknown job_id", 404)
                return True
            if job.status != "done":
                self._send_json({"ok": True, "job": job.snapshot(), "ready": False})
                return True
            self._send_json({"ok": True, "job": job.snapshot(), "ready": True,
                             "payload": {"vapt": job.result, "target": job.source}})
            return True
        return False
