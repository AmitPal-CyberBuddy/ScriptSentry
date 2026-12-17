"""Optional real-browser UI contract (no public target requests).

Install Playwright in a disposable environment and its Chromium browser, then:
  python tests/ui_smoke/vapt_browser_smoke.py
Use SCRIPTSENTRY_BROWSER_EXECUTABLE for an existing Chromium binary.
All API responses are intercepted fixtures; engine correctness is tested by
Python integration/live-engine tests, not by these simulated UI responses.
Screenshots go under ignored .cache/ui-review, never credential-bearing storage.
"""
import json
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = ROOT / ".cache" / "ui-review"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    payload = json.loads((Path(__file__).with_name("vapt_payload.json")).read_text())
    report = payload["payload"]["vapt"]
    report["engines"] = {"native": {"status": "complete"}, "nuclei": {"status": "unavailable"}}
    report["coverage_warnings"] = ["Fixture: Nuclei not installed; coverage is partial."]
    # Verify escaping in a real parser, not only a string assertion.
    report["findings"][0]["title"] += ' <img src=x onerror="window.fixtureXss=true">'
    # Additional UI-only observations exercise pagination and unavailable artifacts.
    report["evidence"] = {"directory": "/fixture/host-only/evidence", "written": False,
                          "files": ["recon.json"], "failed_phases": ["fuzz"], "error": "Fixture disk full"}
    for i in range(27):
        report["findings"].append({"title": f"Evidence fixture {i}", "severity": "INFO",
                                   "engine": "fixture", "phase": "supporting", "evidence": "Fixture excerpt"})
    report["findings"][-27].update(title="Evidence fixture missing", evidence=None)
    report["findings"][-26].update(title="Evidence fixture redacted", evidence="Value [REDACTED]")
    report["findings"][-25].update(title="Evidence fixture clipped", evidence="x" * 21000)
    report["findings"][-24].update(title="Evidence fixture structured", evidence={"headers": ["<script>window.fixtureXss=true</script>"]})
    handler = partial(QuietHandler, directory=str(ROOT / "webui"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    state = {"phase": "done", "canceled": False, "submitted": [], "reject_triage": False}
    errors = []

    def api(route):
        path = urlparse(route.request.url).path
        if path == "/api/health":
            data = {"version": "fixture", "demo_token": "ui-fixture-pairing-not-a-real-secret"}
        elif path == "/api/history":
            if route.request.headers.get("x-scriptsentry-token") == "wrong-fixture-token":
                route.fulfill(status=401, content_type="application/json", body='{"error":"Rejected"}')
                return
            data = {"scans": []}
        elif path == "/api/vapt/engines":
            data = {"engines": {"native": {"status": "ready"}, "nuclei": {"status": "unavailable"}}}
        elif path == "/api/vapt/scan":
            state["submitted"].append(route.request.post_data_json)
            data = {"job_id": "fixture-job"}
        elif path == "/api/vapt/status":
            data = {"job": {"status": "canceled" if state["canceled"] else state["phase"], "percent": 100 if state["phase"] == "done" else 30, "phase": "report"}}
        elif path == "/api/vapt/result":
            data = payload
        elif path == "/api/vapt/cancel":
            state["canceled"] = True
            data = {"ok": True}
        elif path == "/api/triage":
            data = {"ok": not state["reject_triage"], "error": "Fixture triage denied"}
        elif path == "/api/vapt/report":
            route.fulfill(status=200, content_type="text/plain", body="Fixture report export")
            return
        else:
            raise AssertionError(f"Unexpected API request: {path}")
        route.fulfill(status=200, content_type="application/json", body=json.dumps(data))

    try:
        with sync_playwright() as pw:
            executable = os.environ.get("SCRIPTSENTRY_BROWSER_EXECUTABLE")
            browser = pw.chromium.launch(executable_path=executable, args=["--no-sandbox", "--no-zygote", "--single-process", "--proxy-server=direct://", "--proxy-bypass-list=*"])
            page = browser.new_page(viewport={"width": 1512, "height": 1100}, reduced_motion="reduce")
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.route("**/api/**", api)
            page.goto(f"http://127.0.0.1:{server.server_port}/vapt/", wait_until="domcontentloaded")
            expect(page.locator("#engine-health")).to_contain_text("native: ready")
            page.locator("#token-field > summary").click()
            page.locator("#pairing-token").fill("wrong-fixture-token")
            page.locator("#save-token").click()
            expect(page.locator("#vapt-error")).to_contain_text("Pairing rejected")
            assert page.evaluate('sessionStorage.getItem("scriptsentry_token")') == "ui-fixture-pairing-not-a-real-secret"
            page.locator("#pairing-token").fill("ui-fixture-pairing-not-a-real-secret")
            page.locator("#save-token").click()
            expect(page.locator("#pairing-token")).to_have_value("")
            expect(page.locator("#vapt-error")).to_be_hidden()
            expect(page.locator("#mod-js")).not_to_be_checked()
            expect(page.locator("#start-scan")).to_be_disabled()
            expect(page.locator("#plan-count")).to_have_text("1 / 3 set")
            page.locator("#plan-next").click()
            expect(page.locator("#target-input")).to_be_focused()
            page.locator('[data-plan-module="recon"]').click()
            expect(page.locator("#mod-recon")).not_to_be_checked()
            expect(page.locator('[data-plan-module="recon"]')).to_have_attribute("aria-pressed", "false")
            page.locator('[data-plan-module="recon"]').click()
            expect(page.locator("#mod-recon")).to_be_checked()
            page.locator("#target-input").fill("https://fixture.invalid")
            expect(page.locator("#start-scan")).to_be_disabled()
            expect(page.locator("#plan-count")).to_have_text("2 / 3 set")
            page.locator("#plan-next").click()
            expect(page.locator("#auth-check")).to_be_focused()
            expect(page.locator("#auth-check")).not_to_be_checked()
            page.locator("#auth-check").check()
            expect(page.locator("#plan-count")).to_have_text("3 / 3 set")
            expect(page.locator("#plan-next")).to_have_text("Run assessment →")
            expect(page.locator("#start-scan")).to_be_enabled()
            expect(page.locator("#plan-target")).to_have_text("https://fixture.invalid")
            page.locator('[data-plan-focus="#profile-select"]').click()
            expect(page.locator("#profile-select")).to_be_focused()
            page.locator("#profile-select").select_option("fast")
            expect(page.locator("#plan-profile")).to_have_text("Fast")
            page.locator("#profile-select").select_option("balanced")
            for module in ("recon", "vuln", "fuzz"):
                page.locator("#mod-" + module).uncheck()
            expect(page.locator("#start-scan")).to_be_disabled()
            expect(page.locator("#plan-readiness")).to_contain_text("Select at least one module")
            page.locator('[data-type="full"]').click()
            page.locator('[data-plan-focus="#engine-nmap"]').click()
            expect(page.locator("#engine-nmap")).to_be_focused()
            assert page.locator("#scan-advanced").evaluate("node => node.open")
            page.locator("#evidence-check").check()
            expect(page.locator("#plan-archive")).to_have_text("Engine-local JSON")
            page.locator("#evidence-check").uncheck()
            page.locator("#scan-advanced > summary").click()
            page.evaluate("document.fonts.ready")
            page.evaluate("window.scrollTo(0,0)")
            page.screenshot(path=str(ARTIFACTS / "vapt-console.png"), full_page=True)
            page.screenshot(path=str(ARTIFACTS / "vapt-studio.png"))
            page.locator(".preflight").screenshot(path=str(ARTIFACTS / "preflight-ready.png"))
            for width in (320, 390, 768, 1024, 1512):
                page.set_viewport_size({"width": width, "height": 900})
                assert not page.evaluate("document.documentElement.scrollWidth > innerWidth"), f"Overflow at {width}px"
            page.set_viewport_size({"width": 390, "height": 844})
            page.locator("#nav-toggle").click()
            expect(page.locator("#nav-toggle")).to_have_attribute("aria-expanded", "true")
            page.locator('#site-nav a[href="../vapt/#history-section"]').click()
            expect(page.locator("#nav-toggle")).to_have_attribute("aria-expanded", "false")
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(ARTIFACTS / "vapt-mobile.png"), full_page=True)
            page.set_viewport_size({"width": 1512, "height": 1100})
            page.locator('[data-type="full"]').focus()
            page.keyboard.press("ArrowRight")
            expect(page.locator('[data-type="recon"]')).to_have_attribute("aria-checked", "true")
            page.locator('[data-type="full"]').click()
            page.locator("#plan-next").click()
            expect(page.locator("#results")).to_be_visible()
            expect(page.locator(".vapt-console")).to_be_hidden()
            expect(page.locator("#edit-setup")).to_be_visible()
            expect(page.locator("#vapt-summary")).to_contain_text("partial")
            assert not page.evaluate("Boolean(window.fixtureXss)")
            page.locator("#finding-search").fill("no-such-fixture-finding")
            expect(page.locator("#panel-overview .finding:visible")).to_have_count(0)
            expect(page.locator("#filter-count")).to_contain_text("0 of")
            page.locator("#finding-search").fill("")
            page.locator("#severity-filter").select_option("High")
            expect(page.locator("#panel-overview .finding:visible")).to_have_count(1)
            page.locator("#severity-filter").select_option("")
            page.locator("#tab-overview").focus()
            page.keyboard.press("ArrowRight")
            expect(page.locator("#tab-recon")).to_have_attribute("aria-selected", "true")
            page.locator("#tab-overview").click()
            page.screenshot(path=str(ARTIFACTS / "vapt-results.png"), full_page=True)
            page.locator("#tab-vuln").click()
            select = page.locator("#panel-vuln .triage-select").first
            select.select_option("confirmed")
            expect(page.locator("#panel-vuln .triage-confirmed")).to_have_count(1)
            page.screenshot(path=str(ARTIFACTS / "vapt-findings.png"), full_page=True)
            page.locator("#tab-evidence").click()
            page.locator(".evidence-context-grid > details").evaluate_all("nodes => nodes.forEach(node => node.open = true)")
            expect(page.locator(".findings-toolbar")).to_be_hidden()
            expect(page.locator("#panel-evidence")).to_contain_text("Fixture disk full")
            page.locator("#evidence-search").fill(report["findings"][0]["title"])
            record = page.locator(".evidence-record").first
            record.locator(":scope > summary").click()
            expect(record.locator(".triage-select")).to_have_value("confirmed")
            state["reject_triage"] = True
            record.locator(".triage-select").select_option("false_positive")
            expect(record.locator(".evidence-copy-status")).to_contain_text("Triage not saved")
            expect(record.locator(".triage-select")).to_have_value("confirmed")
            state["reject_triage"] = False
            page.locator("#evidence-search").fill("")
            page.locator("#evidence-engine").select_option("fixture")
            expect(page.locator(".evidence-record")).to_have_count(25)
            page.locator("#evidence-next").click()
            expect(page.locator(".evidence-record")).to_have_count(2)
            expect(page.locator("#evidence-page")).to_have_text("Page 2 of 2")
            page.locator("#evidence-prev").click()
            for excerpt, message in (("missing", "No observation excerpt supplied"), ("clipped", "Display clipped"), ("redacted", "Redaction markers are present"), ("structured", "<script>window.fixtureXss=true</script>")):
                page.locator("#evidence-search").fill("Evidence fixture " + excerpt)
                expect(page.locator(".evidence-record")).to_have_count(1)
                page.locator(".evidence-record > summary").click()
                expect(page.locator(".evidence-record")).to_contain_text(message)
                if excerpt == "clipped":
                    expect(page.locator(".evidence-record [data-observation-text]")).to_have_text("x" * 20000)
                if excerpt == "structured":
                    page.evaluate("() => { navigator.clipboard.writeText = async () => { throw new Error('Fixture denied'); }; }")
                    page.locator(".evidence-record [data-evidence-copy]").click()
                    expect(page.locator(".evidence-record .evidence-copy-status")).to_contain_text("Copy unavailable or denied")
            page.locator("#evidence-search").fill("")
            page.locator("#evidence-state").select_option("redacted")
            expect(page.locator(".evidence-record")).to_have_count(1)
            page.locator(".evidence-record > summary").click()
            page.set_viewport_size({"width": 1512, "height": 1100})
            page.locator("#tab-evidence").scroll_into_view_if_needed()
            page.locator("#panel-evidence").screenshot(path=str(ARTIFACTS / "vapt-evidence.png"))
            for width in (320, 390, 768, 1024):
                page.set_viewport_size({"width": width, "height": 900})
                assert not page.evaluate("document.documentElement.scrollWidth > innerWidth"), f"Result overflow at {width}px"
            page.screenshot(path=str(ARTIFACTS / "vapt-evidence-mobile.png"), full_page=True)
            page.locator("#evidence-search").fill("no-matching-observations")
            expect(page.locator("#evidence-count")).to_contain_text("No observations match")
            page.locator("#evidence-search").fill("")
            page.locator(".evidence-record > summary").click()
            with page.expect_download() as download:
                page.locator('[data-export="json"]').click()
            assert download.value.suggested_filename.endswith(".json")
            axe_path = os.environ.get("SCRIPTSENTRY_AXE_SCRIPT")
            if axe_path:
                page.evaluate(Path(axe_path).read_text())
                for width in (1512, 390):
                    page.set_viewport_size({"width": width, "height": 900})
                    violations = page.evaluate('async () => (await axe.run(document, {runOnly: {type:"tag", values:["wcag2a","wcag2aa","wcag21aa"]}})).violations')
                    assert not violations, [(v["id"], [n["target"] for n in v["nodes"]]) for v in violations]
            page.set_viewport_size({"width": 1512, "height": 1100})
            state["phase"] = "running"
            page.locator("#edit-setup").click()
            page.locator("#mod-js").check()
            page.locator("#start-scan").click()
            expect(page.locator("#cancel-scan")).to_be_visible()
            page.locator("#target-input").fill("https://second-fixture.invalid")
            expect(page.locator("#start-scan")).to_be_disabled()
            page.screenshot(path=str(ARTIFACTS / "vapt-scanning.png"), full_page=True)
            page.locator("#cancel-scan").click()
            expect(page.locator("#progress-label")).to_have_text("Canceled")
            expect(page.locator("#start-scan")).to_be_enabled()
            assert len(state["submitted"]) == 2
            assert "js" not in state["submitted"][0]["modules"], "JS must be opt-in in the console"
            assert "js" in state["submitted"][1]["modules"], "JS remains available when explicitly selected"
            state["phase"] = "done"
            state["canceled"] = False
            report["findings"] = []
            report.pop("evidence", None)
            page.locator("#start-scan").click()
            expect(page.locator("#results")).to_be_visible()
            page.locator("#tab-evidence").click()
            expect(page.locator("#evidence-count")).to_contain_text("No finding observations supplied")
            expect(page.locator("#panel-evidence")).to_contain_text("No archive metadata supplied")
            expect(page.locator("#evidence-next")).to_be_disabled()
            page.route("**/api/health", lambda route: route.fulfill(status=503, content_type="application/json", body='{"error":"Fixture offline"}'))
            page.locator("#engine-status").click()
            expect(page.locator("#engine-status-text")).to_contain_text("Engine offline")
            assert not errors, errors
            browser.close()
        print("Browser contract passed: responsive setup/results, pairing, authorization, keyboard, filters, escaping, evidence states/pagination/empty reports, clipboard denial, triage rejection/sync, export, cancellation; zero page errors.")
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


if __name__ == "__main__":
    main()
