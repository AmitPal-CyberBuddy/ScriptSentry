"""The assembled dashboard request handler.

``DashboardHandler`` composes the mixins (routes, auth, CORS) over the
stdlib base and owns only the GET/POST *dispatch*: /api/ paths go to the
route mixins, everything else is static UI serving (with the loopback
visitor landing straight on the analysis console).
"""
from urllib.parse import urlparse

from api.analysis_routes import AnalysisRoutesMixin
from api.auth import AuthMixin
from api.cors import CorsMixin
from api.http import BaseHandler
from api.report_routes import ReportRoutesMixin
from api.vapt_routes import VaptRoutesMixin


def _engine_version():
    from core.version import __version__

    return __version__


class DashboardHandler(AuthMixin, CorsMixin, ReportRoutesMixin, VaptRoutesMixin, AnalysisRoutesMixin, BaseHandler):
    """Serves the single-page dashboard and answers analysis requests."""

    server_version = f"ScriptSentryDashboard/{_engine_version()}"

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            if self._reject_untrusted_origin():
                return
            if parsed.path == "/api/health":
                self._handle_health()
                return
            if self._handle_vapt_get(parsed):
                return
            if self._handle_api_get(parsed):
                return
            self._send_error_json("Not found", 404)
            return
        # Browsers probe /favicon.ico regardless of the <link rel="icon"> tag;
        # point it at the real brand asset instead of logging a 404.
        if parsed.path in ("/favicon.ico", "/favicon.png"):
            self.send_response(302)
            self.send_header("Location", "/assets/favicon.svg")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        # The dashboard is: `vapt/index.html` (VAPT console, default),
        # `tool/index.html` (JS-only analyzer), `help/index.html`, `home/index.html`
        # (landing/overview) and `changelog/index.html`.  A local engine is
        # launched to *use* the tool, so loopback visitors land on VAPT.
        #
        # This is a real 302, not a silent rewrite of self.path: a rewrite
        # serves the console's HTML at "/" while the browser's base URL stays
        # "/", so every relative asset in that page (app.js, vapt.css) resolves
        # against the webroot instead of /vapt/ -- the page then runs the JS
        # analyzer's bundle and loads HTML where CSS should be.
        if parsed.path == "/":
            self.send_response(302)
            self.send_header("Location", "/vapt/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        return super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        if self._reject_untrusted_origin():
            return
        if not parsed.path.startswith("/api/"):
            self._send_error_json("Unknown endpoint", 404)
            return
        if not self._require_api_auth():
            return
        body = self._read_json_body()
        if body is None:
            return
        if parsed.path == "/api/report":
            self._handle_report(parsed, body)
            return
        if self._handle_vapt_post(parsed, body):
            return
        if self._handle_api_post(parsed, body):
            return
        self._send_error_json("Unknown endpoint", 404)

    def do_DELETE(self):
        """Destructive API routes (history deletion).

        The same gates POST uses — untrusted-origin rejection first, then the
        pairing token — so a cross-site page cannot delete local history even
        if it guesses a URL, and a missing/invalid token is refused before any
        file is touched.
        """
        parsed = urlparse(self.path)
        if self._reject_untrusted_origin():
            return
        if not parsed.path.startswith("/api/"):
            self._send_error_json("Unknown endpoint", 404)
            return
        if not self._require_api_auth():
            return
        if self._handle_api_delete(parsed):
            return
        self._send_error_json("Unknown endpoint", 404)


def _engine_version():
    from core.version import __version__

    return __version__
