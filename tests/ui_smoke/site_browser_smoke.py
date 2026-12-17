"""Optional browser contract for ALL workspace routes and analyzer result views.

python tests/ui_smoke/site_browser_smoke.py
Requires development-only Playwright/Chromium; no scanner or public target is
contacted. API calls are intercepted, and the analyzer uses its generated,
explicitly labelled demo report. See docs/VAPT.md for browser setup.
"""
import json
from contextlib import suppress
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = ROOT / ".cache" / "ui-review"
ROUTES = ("home", "tool", "help", "rules", "changelog", "vapt")


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def copyfile(self, source, outputfile):
        with suppress(BrokenPipeError, ConnectionResetError):
            super().copyfile(source, outputfile)


def main():
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(ROOT / "webui")))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    errors = []
    axe = os.environ.get("SCRIPTSENTRY_AXE_SCRIPT")

    def api(route):
        path = urlparse(route.request.url).path
        if path == "/api/health":
            data = {"version": "fixture", "status": "ok", "token_required": True}
        elif path == "/api/vapt/engines":
            data = {"engines": {"native": {"status": "ready"}}}
        elif path.startswith("/api/history"):
            data = {"ok": True, "scans": [], "count": 0}
        elif path == "/api/storage":
            data = {"ok": True}
        else:
            # A UI-only review must never accidentally start a real scan.
            route.fulfill(status=401, content_type="application/json", body='{"error":"UI fixture: engine not paired"}')
            return
        route.fulfill(status=200, content_type="application/json", body=json.dumps(data))

    def overflow(page, name):
        for width in (320, 390, 768, 1024, 1440):
            page.set_viewport_size({"width": width, "height": 1000})
            assert not page.evaluate("document.documentElement.scrollWidth > innerWidth"), f"{name}: overflow at {width}px"

    def accessibility(page, name):
        if not axe:
            return
        page.evaluate(Path(axe).read_text())
        for width in (390, 1440):
            page.set_viewport_size({"width": width, "height": 1000})
            violations = page.evaluate('async () => (await axe.run(document, {runOnly:{type:"tag",values:["wcag2a","wcag2aa","wcag21aa"]}})).violations')
            assert not violations, (name, width, [(v["id"], [n["target"] for n in v["nodes"]]) for v in violations])

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ.get("SCRIPTSENTRY_BROWSER_EXECUTABLE"), args=["--no-sandbox", "--no-zygote", "--single-process", "--proxy-server=direct://", "--proxy-bypass-list=*"])
            page = browser.new_page(viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.route("**/api/**", api)
            base = f"http://127.0.0.1:{server.server_port}"
            for route in ROUTES:
                page.goto(base + "/" + route + "/", wait_until="domcontentloaded")
                expect(page.locator("#site-nav [aria-current=page]")).to_have_count(1)
                expect(page.locator("#site-nav [aria-current=page]")).to_have_attribute("href", f"../{route}/")
                page.evaluate("document.fonts.ready")
                assert page.locator("#particles").count() == 0
                page.locator("#quick-switch").click()
                expect(page.locator(".switcher")).to_be_visible()
                page.locator(".switcher input").fill("no-such-workspace-page")
                expect(page.locator(".switcher-results")).to_contain_text("No matching pages")
                page.locator(".switcher input").fill("analyzer")
                page.keyboard.press("ArrowDown")
                expect(page.locator(".switcher-results a")).to_be_focused()
                overflow(page, route + "-switcher")
                accessibility(page, route + "-switcher")
                page.keyboard.press("Escape")
                expect(page.locator(".switcher")).to_be_hidden()
                expect(page.locator("#quick-switch")).to_be_focused()
                overflow(page, route)
                accessibility(page, route)
                page.set_viewport_size({"width": 390, "height": 844})
                page.locator("#nav-toggle").click()
                expect(page.locator("#nav-toggle")).to_have_attribute("aria-expanded", "true")
                expect(page.locator('#site-nav a[href="../rules/"]')).to_be_visible()
                page.keyboard.press("Escape")
                expect(page.locator("#nav-toggle")).to_have_attribute("aria-expanded", "false")
                page.evaluate("window.scrollTo(0,0)")
                page.screenshot(path=str(ARTIFACTS / f"{route}-mobile.png"))
                page.set_viewport_size({"width": 1440, "height": 1000})
                page.screenshot(path=str(ARTIFACTS / f"{route}-desktop.png"))
                print(f"Verified {route}: shared shell, mobile menu, responsive layout" + (", axe A/AA" if axe else ""))
            page.keyboard.press("Control+k")
            expect(page.locator(".switcher")).to_be_visible()
            page.locator(".switcher input").fill("JS analyzer")
            page.screenshot(path=str(ARTIFACTS / "workspace-switcher.png"))
            page.keyboard.press("Enter")
            page.wait_for_url("**/tool/")
            expect(page.locator(".switcher")).to_be_hidden()
            page.goto(base + "/tool/", wait_until="domcontentloaded")
            expect(page.locator("#code-input")).to_have_value("")
            page.locator("#load-sample").click()
            assert "ScriptSentry sample bundle" in page.locator("#code-input").input_value()
            page.locator("#code-input").fill("")
            page.locator('[data-pane="url"]').click()
            expect(page.locator("#url-input")).to_be_visible()
            page.locator('[data-pane="code"]').click()
            page.locator('[data-input="upload"]').click()
            expect(page.locator('[data-input-pane="upload"]')).to_be_visible()
            page.locator('[data-input="paste"]').click()
            page.locator("#demo-report").click()
            expect(page.locator("#results")).to_be_visible()
            for view in ("overview", "findings", "scripts", "intelligence", "runtime"):
                page.locator(f'.view-tab[data-view="{view}"]').click()
                expect(page.locator(f'.view-tab[data-view="{view}"]')).to_have_attribute("aria-selected", "true")
                if view == "findings":
                    expect(page.locator("#unified-findings .evidence-disclosure").first).to_be_visible()
                    page.locator("#unified-findings .evidence-disclosure > summary").first.click()
                    expect(page.locator("#unified-findings .evidence-observation").first).to_contain_text("Beta JavaScript analysis")
                overflow(page, "analyzer-" + view)
                accessibility(page, "analyzer-" + view)
                page.locator("#view-tabs").evaluate("el => el.scrollIntoView({block: 'start'})")
                page.screenshot(path=str(ARTIFACTS / f"analyzer-{view}.png"))
            page.locator("#hero-setup").click()
            expect(page.locator("#privacy-modal")).to_be_visible()
            overflow(page, "setup-dialog")
            accessibility(page, "setup-dialog")
            page.locator("#storage-section").scroll_into_view_if_needed()
            page.screenshot(path=str(ARTIFACTS / "analyzer-storage.png"))
            page.keyboard.press("Escape")
            expect(page.locator("#privacy-modal")).to_be_hidden()
            page.goto(base + "/404.html", wait_until="domcontentloaded")
            expect(page.locator('a[href="vapt/"]')).to_be_visible()
            overflow(page, "404")
            accessibility(page, "404")
            page.screenshot(path=str(ARTIFACTS / "404.png"))
            page.goto(base + "/index.html", wait_until="domcontentloaded")
            page.wait_for_url("**/home/")
            assert not errors, errors
            browser.close()
        print("Site browser contract passed; zero page errors. VAPT scan lifecycle has its own browser contract.")
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


if __name__ == "__main__":
    main()
