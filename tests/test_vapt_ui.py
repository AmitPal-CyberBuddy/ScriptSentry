"""VAPT console + help page quality gates.

The VAPT UI ships as static files (no build step), so these checks are the
build step for it — the same class of gate ``test_links.py`` applies to the
original pages, extended to the pages added for VAPT:

  * every internal link/asset resolves (a dead "Console" link is invisible
    until a visitor clicks it),
  * exactly one <h1>, no inline scripts (the CSP forbids them),
  * the console's live regions exist, because scan progress is announced
    through them,
  * the API contract the JS consumes matches the server routes — a renamed
    endpoint would otherwise fail only at runtime, in the browser,
  * the legal/authorization copy exists on both pages.
"""
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEBUI = os.path.join(ROOT, "webui")

PAGES = ("vapt/index.html", "help/index.html")
SRC = {}
for page in PAGES:
    with open(os.path.join(WEBUI, page), encoding="utf-8") as fh:
        SRC[page] = fh.read()

with open(os.path.join(WEBUI, "vapt", "app.js"), encoding="utf-8") as fh:
    APP_JS = fh.read()


def _resolve(page, target):
    """Resolve an href against the page that contains it, like a browser."""
    if not target:
        return page
    if target.startswith("/"):
        resolved = target.lstrip("/")
        if target.endswith("/") or not resolved:
            resolved += "index.html"
        return os.path.normpath(resolved)
    if target.endswith("/"):
        target += "index.html"
    return os.path.normpath(os.path.join(os.path.dirname(page), target))


class VaptLinkTest(unittest.TestCase):
    def test_internal_links_and_assets_exist(self):
        missing = []
        for page, src in SRC.items():
            refs = re.findall(r'(?:href|src)="([^"]+)"', src)
            for ref in refs:
                if not ref or ref.startswith(("#", "mailto:", "http", "data:")):
                    continue
                target = ref.split("#")[0].split("?")[0]
                if not target:
                    continue
                resolved = _resolve(page, target)
                if not os.path.isfile(os.path.join(WEBUI, resolved)):
                    missing.append(f"{page}: {ref}")
        self.assertEqual([], missing, "VAPT pages link to missing files")

    def test_cross_page_navigation_reaches_the_console(self):
        for page, src in SRC.items():
            if page == "vapt/index.html":
                continue
            self.assertTrue(
                any(_resolve(page, t) == os.path.join("vapt", "index.html")
                    for t in re.findall(r'href="([^"]+)"', src)),
                f"{page} must link into the VAPT console")


class VaptMarkupTest(unittest.TestCase):
    def test_exactly_one_h1_per_page(self):
        for page, src in SRC.items():
            self.assertEqual(len(re.findall(r"<h1\b", src)), 1,
                             f"{page} must have exactly one <h1>")

    def test_no_inline_scripts(self):
        # The pages ship a CSP with script-src 'self'.
        for page, src in SRC.items():
            inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", src)
            self.assertEqual([], inline,
                             f"{page} has an inline <script> the CSP would block")

    def test_console_has_live_regions_for_scan_state(self):
        src = SRC["vapt/index.html"]
        self.assertIn('aria-live="polite"', src)
        self.assertIn('role="alert"', src)
        # Progress bar semantics: the percentage is text, not colour alone.
        self.assertIn('id="progress-pct"', src)
        self.assertIn('id="phase-steps"', src)

    def test_authorization_gate_is_present_and_blocks_the_button(self):
        src = SRC["vapt/index.html"]
        self.assertIn('id="auth-check"', src)
        self.assertIn('id="start-scan"', src)
        self.assertIn("disabled", src)
        # The JS must require the checkbox, not merely display it.
        self.assertRegex(APP_JS, r"els\.auth\.checked")
        self.assertRegex(APP_JS, r"els\.start\.disabled\s*=")

    def test_legal_and_local_only_copy_on_both_pages(self):
        for page, src in SRC.items():
            self.assertRegex(src, r"(?i)written authorization|authori[sz]ed testing|"
                                  r"permission to test",
                             f"{page} must state the authorization requirement")
            self.assertRegex(src, r"(?i)local|your machine",
                             f"{page} must state that the tool runs locally")


class VaptStyleTest(unittest.TestCase):
    """Every class the console uses must have a rule somewhere.

    A stylesheet-only UI fails silently: a misspelled class still renders, it
    just renders as an unstyled block that nobody notices in a screenshot.
    (This caught `.btn.primary` being a no-op on the primary action.)
    """

    def test_every_class_used_has_a_rule(self):
        css = ""
        for name in ("vapt.css", "styles.css"):
            with open(os.path.join(WEBUI, "vapt" if name == "vapt.css" else "", name)
                      if name == "vapt.css" else os.path.join(WEBUI, name),
                      encoding="utf-8") as fh:
                css += fh.read()
        defined = set(re.findall(r"\.([a-zA-Z][\w-]*)", css))
        for page, src in SRC.items():
            used = {c for m in re.findall(r'class="([^"]+)"', src) for c in m.split()}
            missing = sorted(used - defined)
            self.assertEqual([], missing, f"{page} uses undefined classes: {missing}")

    def test_tokens_used_by_the_vapt_stylesheet_are_declared(self):
        with open(os.path.join(WEBUI, "styles.css"), encoding="utf-8") as fh:
            tokens = set(re.findall(r"(--[\w-]+)\s*:", fh.read()))
        with open(os.path.join(WEBUI, "vapt", "vapt.css"), encoding="utf-8") as fh:
            used = set(re.findall(r"var\((--[\w-]+)", fh.read()))
        self.assertEqual(set(), used - tokens,
                         "vapt.css references design tokens styles.css never declares")


class VaptApiContractTest(unittest.TestCase):
    """The JS and the server must agree on every endpoint and field."""

    SERVER = {}
    for module in ("api/vapt_routes.py", "api/handlers.py"):
        with open(os.path.join(ROOT, module), encoding="utf-8") as fh:
            SERVER[module] = fh.read()

    def test_every_called_endpoint_is_routed_server_side(self):
        called = set(re.findall(r'"(/api/vapt/[a-z]+)', APP_JS))
        self.assertTrue(called, "the console must call the VAPT API")
        routed = set()
        for src in self.SERVER.values():
            routed |= set(re.findall(r'"(/api/vapt/[a-z]+)', src))
        self.assertEqual(set(), called - routed,
                         "console calls an endpoint the server does not route")

    def test_job_fields_read_by_the_console_are_emitted(self):
        # The console polls these; a rename on the server would silently
        # freeze the progress bar at 0%.
        for field in ("status", "phase", "percent", "message"):
            self.assertIn(field, APP_JS)
        with open(os.path.join(ROOT, "core", "jobs.py"), encoding="utf-8") as fh:
            jobs_src = fh.read()
        for field in ("status", "phase", "percent", "message"):
            self.assertIn(f'"{field}":', jobs_src,
                          f"Job.snapshot() must expose {field!r}")

    def test_root_route_serves_the_vapt_console(self):
        src = self.SERVER["api/handlers.py"]
        self.assertIn('self.path = "/vapt/index.html"', src,
                      "loopback / must land on the VAPT console")

    def test_report_route_accepts_every_export_the_console_offers(self):
        offered = set(re.findall(r'data-export="([a-z]+)"', SRC["vapt/index.html"]))
        self.assertEqual({"html", "txt", "json", "csv"}, offered)
        for fmt in offered:
            self.assertIn(f'fmt == "{fmt}"', self.SERVER["api/vapt_routes.py"],
                          f"/api/vapt/report does not render {fmt}")


class VaptConsoleRuntimeTest(unittest.TestCase):
    """Run the console's real JS against a DOM stub and a captured payload.

    The rendering code is the only part of the UI that cannot be checked by
    reading markup: a typo inside a template literal throws at poll time,
    after the operator has already waited for a scan. ``node`` is used when
    available; the suite skips (not fails) where Node is not installed, so a
    minimal CI image still passes.
    """

    SCRIPT = os.path.join(ROOT, "tests", "ui_smoke", "vapt_console_smoke.js")

    def test_console_renders_a_real_payload(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        result = subprocess.run([node, self.SCRIPT], capture_output=True,
                                text=True, timeout=120)
        self.assertEqual(result.returncode, 0,
                         f"console smoke test failed:\n{result.stdout}\n{result.stderr}")
        self.assertIn("all console smoke checks passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
