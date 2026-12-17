"""Site-wide design contracts, including generated resource pages."""
import re
import unittest
from pathlib import Path

from tools.site_shell import ROUTES, render_header

ROOT = Path(__file__).resolve().parents[1]
WEBUI = ROOT / "webui"


class SharedWorkspaceDesignTest(unittest.TestCase):
    def test_every_full_page_uses_the_same_navigation_source(self):
        for route in ROUTES:
            with self.subTest(route=route):
                src = (WEBUI / route / "index.html").read_text()
                header = re.search(r'  <header class="site-header".*?</header>', src, re.S)
                self.assertIsNotNone(header)
                self.assertEqual(render_header(route), header.group())
                self.assertEqual(1, header.group().count('aria-current="page"'))

    def test_every_full_page_loads_shared_design_and_menu(self):
        for route in ROUTES:
            with self.subTest(route=route):
                src = (WEBUI / route / "index.html").read_text()
                self.assertRegex(src, r'<body class="workspace"(?:\s[^>]*)?>')
                self.assertRegex(src, r'href="(?:/|\.\./)styles\.css"')
                self.assertIn('src="../shell.js"', src)
                self.assertNotIn('id="particles"', src)
                self.assertNotIn('class="hero-signal"', src)
                if route != "vapt":
                    self.assertNotIn('href="/vapt/vapt.css"', src)

    def test_shared_fonts_and_palette_are_not_assessment_only(self):
        shared = (WEBUI / "styles.css").read_text()
        assessment = (WEBUI / "vapt" / "vapt.css").read_text()
        self.assertIn('font-family: Geist;', shared)
        self.assertIn('--bg: #0a101b', shared)
        self.assertIn('.workspace .modal', shared)
        self.assertNotIn('@font-face', assessment)

    def test_recovery_pages_use_matching_palette_and_assessment_link(self):
        for name in ("index.html", "404.html"):
            with self.subTest(page=name):
                src = (WEBUI / name).read_text()
                self.assertIn('#0a101b', src)
                self.assertIn('Geist, system-ui, sans-serif', src)
                self.assertIn('href="vapt/"', src)
                self.assertIn('href="styles.css"', src)

    def test_standalone_analyzer_is_a_tool_not_primary_workspace_navigation(self):
        header = render_header("vapt")
        self.assertLess(header.index('>Assessments</a>'), header.index('>Tools</span>'))
        self.assertLess(header.index('>Tools</span>'), header.index('>JS analyzer <span'))
        self.assertLess(header.index('>JS analyzer <span'), header.index('>Resources</span>'))

    def test_console_keeps_js_opt_in_without_a_competing_preset(self):
        src = (WEBUI / "vapt" / "index.html").read_text()
        app = (WEBUI / "vapt" / "app.js").read_text()
        self.assertIn('>Combined assessment</span>', src)
        self.assertIn('id="mod-js" /> JavaScript analysis (optional)', src)
        self.assertNotIn('data-type="js"', src)
        self.assertIn('full: ["recon","vuln","fuzz"]', app)
        self.assertIn('Authenticated JavaScript analysis and Nuclei are unsupported', src)

    def test_overview_leads_with_assessments_and_analyzer_has_scope_notice(self):
        overview = (WEBUI / "home" / "index.html").read_text()
        tool = (WEBUI / "tool" / "index.html").read_text()
        self.assertIn('Assess the surface.', overview)
        self.assertNotIn('Two tools', overview)
        self.assertIn('data-surface="analyzer"', tool)
        self.assertIn('Authenticated JavaScript analysis is unsupported', tool)

    def test_studio_progressive_configuration_and_local_navigation(self):
        src = (WEBUI / "vapt" / "index.html").read_text()
        self.assertIn('id="plan-target"', src)
        self.assertIn('class="preflight"', src)
        self.assertIn('id="plan-next"', src)
        self.assertIn('data-plan-module="recon" aria-pressed="true"', src)
        self.assertNotIn('LIVE CONFIGURATION', src)
        self.assertNotIn('Your assessment plan', src)
        self.assertIn('id="plan-readiness" role="status"', src)
        self.assertIn('<details class="scan-advanced"', src)
        self.assertIn('id="edit-setup"', src)
        self.assertIn('id="token-field" open', src)
        for route in ROUTES:
            self.assertIn('id="quick-switch"', render_header(route))
        shell = (WEBUI / "shell.js").read_text()
        self.assertIn('dialog.showModal()', shell)
        self.assertIn('event.metaKey || event.ctrlKey', shell)
        self.assertNotIn('fetch(', shell)

    def test_analyzer_dynamic_finding_containers_are_semantic_lists(self):
        src = (WEBUI / "tool" / "index.html").read_text()
        for name in ("exec-findings", "priority-list", "unified-findings", "risk-signals", "flow-panel"):
            self.assertIn(f'<ul class="find-list" id="{name}">', src)


if __name__ == "__main__":
    unittest.main()
