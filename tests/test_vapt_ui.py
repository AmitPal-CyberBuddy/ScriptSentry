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

    def test_no_emoji_in_headings(self):
        """Emoji render as tofu boxes on machines without an emoji font.

        Minimal Linux/CI images and many corporate desktops ship no color
        emoji font, so a scan-note heading turns into a blank square. Text
        labels are legible everywhere.
        """
        emoji = [c for c in range(0x1F300, 0x1FAFF)] + [0x2696, 0x26A0]
        for page in ("vapt/index.html", "help/index.html"):
            with open(os.path.join(WEBUI, page), encoding="utf-8") as fh:
                html = fh.read()
            bad = sorted({ch for ch in html if ord(ch) in emoji})
            self.assertEqual([], bad, f"{page} uses emoji that may render as tofu: {bad}")

    def test_both_pages_carry_the_brand_mark(self):
        """A header without its logo reads as an unstyled/broken page.

        /vapt/ renders the inline SVG shield; /help/ rendered only the word
        mark, so the two headers looked like different products.
        """
        for page in ("vapt/index.html", "help/index.html"):
            with open(os.path.join(WEBUI, page), encoding="utf-8") as fh:
                html = fh.read()
            self.assertIn('class="mark"', html, f"{page} is missing the logo mark")
            self.assertIn("<svg", html, f"{page} is missing the logo SVG")
            self.assertIn("linearGradient", html, f"{page} is missing the logo gradient")

    def test_hidden_controls_are_actually_hidden(self):
        """``[hidden]`` loses to a component's display:flex — enforce it."""
        css_path = os.path.join(WEBUI, "vapt", "vapt.css")
        with open(css_path, encoding="utf-8") as fh:
            css = fh.read()
        self.assertIn("[hidden]", css,
                      "buttons/blocks that start hidden must beat display:flex")
        self.assertIn("display: none", css)

    def test_workspace_has_real_result_filters_not_example_metrics(self):
        src = SRC["vapt/index.html"]
        self.assertIn('class="workspace"', src)
        self.assertIn('id="finding-search"', src)
        self.assertIn('id="severity-filter"', src)
        self.assertIn('id="filter-count" aria-live="polite"', src)
        self.assertNotIn('id="particles"', src)
        self.assertNotIn('class="signal-risk"', src)

    def test_evidence_renderer_edge_cases(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        result = subprocess.run([node, os.path.join(ROOT, "tests", "ui_smoke", "evidence_smoke.js")],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_connection_pairing_is_verified_and_origin_bound(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        result = subprocess.run([node, os.path.join(ROOT, "tests", "ui_smoke", "connection_smoke.js")],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_shared_evidence_renderer_is_loaded_before_apps(self):
        for page, app in (("vapt/index.html", "/vapt/app.js"), ("tool/index.html", "../app.js")):
            src = SRC.get(page)
            if src is None:
                with open(os.path.join(WEBUI, page), encoding="utf-8") as fh:
                    src = fh.read()
            self.assertLess(src.index('src="../evidence.js"'), src.index(f'src="{app}"'))

    def test_tabs_have_associated_panels_and_progress_has_semantics(self):
        src = SRC["vapt/index.html"]
        for name in ("overview", "recon", "vuln", "fuzz", "js", "evidence", "report"):
            self.assertIn(f'id="tab-{name}" aria-controls="panel-{name}"', src)
            self.assertIn(f'role="tabpanel" aria-labelledby="tab-{name}"', src)
        self.assertIn('role="progressbar"', src)
        self.assertIn('aria-valuenow="0"', src)
        self.assertIn('aria-expanded="false" aria-controls="site-nav"', src)

    def test_workspace_fonts_are_self_hosted_with_licenses(self):
        with open(os.path.join(WEBUI, "styles.css"), encoding="utf-8") as css:
            sources = re.findall(r"src: url\('([^']+\.woff2)'\)", css.read())
        self.assertEqual(2, len(sources))
        for source in sources:
            self.assertTrue(source.startswith("assets/fonts/"))
            self.assertTrue(os.path.isfile(os.path.join(WEBUI, source.lstrip("/"))))
        for name in ("Geist-LICENSE.txt", "GeistMono-LICENSE.txt"):
            with open(os.path.join(WEBUI, "assets", "fonts", name), encoding="utf-8") as license_file:
                self.assertIn("SIL OPEN FONT LICENSE", license_file.read())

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


class VaptCharsetTest(unittest.TestCase):
    """Every text response must declare UTF-8, or the UI renders mojibake.

    ``end_headers`` sends ``X-Content-Type-Options: nosniff``, which forbids
    the browser from sniffing. ``mimetypes`` returns bare ``text/html`` for
    .html/.css/.js, so with nosniff the browser falls back to Latin-1 and each
    UTF-8 character (``->``, em dash, middot) becomes ``â†’``. The header and
    the nosniff header only make sense together, which is why this is asserted
    as a pair rather than as a bare string match.
    """

    def _guess(self, filename):
        # `super().guess_type()` needs a real instance, not the bare class.
        # No socket is attached: guess_type only reads the filename.
        from api.http import BaseHandler
        return BaseHandler.__new__(BaseHandler).guess_type(filename)

    def test_text_types_declare_utf8(self):
        for name in ("index.html", "app.js", "vapt.css", "styles.css",
                     "site.webmanifest", "report.txt", "data.csv"):
            ctype = self._guess(name)
            self.assertIn("charset=utf-8", ctype,
                          f"{name} served as {ctype!r}: the browser assumes Latin-1")

    def test_charset_is_not_double_appended(self):
        for name in ("index.html", "app.js"):
            ctype = self._guess(name)
            self.assertEqual(1, ctype.lower().count("charset="),
                             f"{name} declared the charset twice: {ctype!r}")

    def test_binary_types_are_left_alone(self):
        # A charset on an image is meaningless and can confuse strict clients.
        for name in ("favicon.svg", "logo.png", "font.woff2"):
            ctype = self._guess(name)
            self.assertNotIn("charset", ctype, f"{name} should not carry a charset")

    def test_nosniff_is_sent(self):
        """The charset only matters because sniffing is disabled."""
        with open(os.path.join(ROOT, "api", "http.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("nosniff", src,
                      "nosniff without charset is the exact mojibake bug")


class VaptAssetResolutionTest(unittest.TestCase):
    """Assets must resolve the way the ENGINE serves these pages.

    The console is reachable at two URLs: ``/`` (a 302 to ``/vapt/``) and the
    directory URLs. A page that says ``src="app.js"`` is correct when served
    at ``/vapt/`` but catastrophic at ``/``: it resolves to ``/app.js`` -- the
    JS analyzer's bundle -- which returns 200, so nothing 404s and the wrong
    program runs silently (observed: pairing never happened, nothing worked).
    ``href="vapt.css"`` at ``/`` loads the 404 page as a stylesheet instead.

    Root-relative paths (``/vapt/app.js``) are correct at every URL, and the
    only absolute links allowed are ones the webroot really serves.
    """

    PAGES = {"vapt/index.html": "/vapt/", "help/index.html": "/help/"}
    WEBROOT_FILES = {"app.js", "config.js", "styles.css", "index.html", "404.html"}

    def test_assets_resolve_when_served_from_the_directory_url(self):
        from urllib.parse import urljoin
        for page, src in SRC.items():
            for ref in re.findall(r'(?:href|src)="([^"]+)"', src):
                if not ref or ref.startswith(("#", "http", "mailto:", "data:")):
                    continue
                resolved = urljoin("http://engine" + self.PAGES[page], ref)
                self.assertTrue(resolved.startswith("http://engine/"),
                                f"{page}: {ref} escapes the site root")

    def test_no_relative_asset_collides_with_a_webroot_file(self):
        """Catches ``src="app.js"`` (which becomes /app.js at the root URL)."""
        from urllib.parse import urljoin
        offenders = []
        for page, src in SRC.items():
            for ref in re.findall(r'(?:href|src)="([^"]+)"', src):
                if not ref or ref.startswith(("#", "http", "/", "mailto:", "data:")):
                    continue
                # A relative reference is dangerous precisely because the page
                # is also served at "/": it resolves to the webroot there.
                resolved = urljoin("http://engine/", ref)
                path = resolved.split("http://engine")[-1]
                if path.count("/") == 1 and path.lstrip("/") in self.WEBROOT_FILES:
                    offenders.append(f"{page}: {ref} -> {path}")
        self.assertEqual([], offenders,
                         "relative asset shadows a webroot file when the page is "
                         "served at '/': " + "; ".join(offenders))

    def test_references_agree_at_root_alias_and_directory_url(self):
        """Sibling-qualified shell links work both at / and /vapt/.

        Bare app.js is still rejected by the collision test above; ../ links
        also preserve the project prefix when hosted under /ScriptSentry/.
        """
        from urllib.parse import urljoin
        for page, src in SRC.items():
            for ref in re.findall(r'(?:href|src)="([^"]+)"', src):
                if ref.startswith(("#", "http", "mailto:", "data:")):
                    continue
                self.assertEqual(urljoin("http://engine/", ref),
                                 urljoin("http://engine" + self.PAGES[page], ref),
                                 f"{page}: {ref} changes at the root alias")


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
        self.assertIn('self.send_header("Location", "/vapt/")', src,
                      "loopback / must redirect to the VAPT console (a silent "
                      "rewrite keeps the browser's base URL at '/', which breaks "
                      "every relative asset in the page)")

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
