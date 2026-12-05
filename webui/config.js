/* ScriptSentry frontend configuration
 * --------------------------------------
 * Privacy-first setup:
 *  - GitHub Pages hosts this UI.
 *  - The Python analyzer runs ONLY on the user's machine via `server.py`.
 *  - This file decides where the dashboard sends /api requests.
 *
 * Behavior:
 *  - When the page is already served from localhost/127.0.0.1 (local server),
 *    it talks to the same origin (your local server).
 *  - When the page is hosted on GitHub Pages, it talks to the user's local
 *    engine at http://127.0.0.1:8000 (default port).
 *
 * The engine requires a pairing token printed by server.py.  It is kept in
 * sessionStorage by app.js and is never placed in the URL or sent to a cloud.
 * Set SCRIPTSENTRY_API before this file if the engine is hosted elsewhere.
 */
(function () {
  // Mark the document as script-enabled *before* the body renders so the
  // scroll-reveal stylesheet can hide elements without ever hiding them from
  // a visitor whose JavaScript failed to load.
  try {
    document.documentElement.classList.add("js-reveal");
  } catch (err) {
    /* nothing to do — the page stays fully visible */
  }

  var host = window.location.hostname || "";
  var isLocalHost = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])$/.test(host);
  // A private-network host (LAN address, container/preview host such as
  // *.e2b.app, or intranet name) is served BY this engine too. Only the
  // hosted GitHub Pages build has to reach across to 127.0.0.1: there the
  // page's own origin has no API at all.
  var isGithubPages = /\.github\.io$/.test(host);

  window.SCRIPTSENTRY_API = window.SCRIPTSENTRY_API || (isGithubPages
    ? "http://127.0.0.1:8000" // hosted UI → the visitor's local engine
    : window.location.origin); // served by server.py (loopback or LAN/preview)
  window.SCRIPTSENTRY_API_TOKEN = window.SCRIPTSENTRY_API_TOKEN || "";
})();
