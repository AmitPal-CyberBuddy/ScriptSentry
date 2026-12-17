/* ScriptSentry Web dashboard */
(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  // Icon set: small stroke SVGs (feather-style geometry, 24x24, currentColor)
  // replacing the emoji chrome. Emoji render differently on every platform
  // and read as decoration; these are crisp at any size and inherit the
  // text color. All UI icons live here so the set stays coherent.
  const ICON_PATHS = {
    shield: '<path d="M12 3l7 3v5c0 4.6-3 7.7-7 9.3C8 18.7 5 15.6 5 11V6z"/>',
    key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
    vial: '<path d="M10 2v6.3L4.6 17.9A2 2 0 0 0 6.4 21h11.2a2 2 0 0 0 1.8-3.1L14 8.3V2"/><path d="M8.5 2h7"/><path d="M7 15h10"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a13.5 13.5 0 0 1 0 18 13.5 13.5 0 0 1 0-18z"/>',
    bolt: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    bug: '<path d="M8 6l-1-2M16 6l1-2"/><rect x="8" y="6" width="8" height="12" rx="4"/><path d="M8 12H3M21 12h-5M8 8L5 6M16 8l3-2M8 16l-3 2M16 16l3 2"/>',
    alert: '<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    gear: '<circle cx="12" cy="12" r="3.2"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M19.1 4.9L17 7M7 17l-2.1 2.1"/>',
    sparkles: '<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z"/><path d="M18.5 14.5l.8 1.9 1.9.8-1.9.8-.8 1.9-.8-1.9-1.9-.8 1.9-.8z"/>',
    layers: '<path d="M12 2l10 5-10 5L2 7z"/><path d="M2 12l10 5 10-5"/><path d="M2 17l10 5 10-5"/>',
    star: '<path d="M12 2.5l2.9 6 6.6.9-4.8 4.6 1.2 6.5L12 17.4l-5.9 3.1 1.2-6.5L2.5 9.4l6.6-.9z"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/>',
    scale: '<path d="M12 3v18M5 21h14M6 3h12"/><path d="M6 3L3 10a3.2 3.2 0 0 0 6 0z"/><path d="M18 3l-3 7a3.2 3.2 0 0 0 6 0z"/>',
    tool: '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>',
    check: '<path d="M20 6L9 17l-5-5"/>',
    x: '<path d="M18 6L6 18M6 6l12 12"/>',
    download: '<path d="M12 3v12"/><path d="M6 11l6 6 6-6"/><path d="M4 21h16"/>',
    palette: '<path d="M12 3a9 9 0 1 0 0 18h1.5a2.5 2.5 0 0 0 0-5H12a2 2 0 0 1 0-4h6.5A3.5 3.5 0 0 0 22 8.5C22 5.5 17.5 3 12 3z"/><path d="M7.5 10.5h.01M10.5 7h.01M15 7h.01"/>',
    target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5.5"/><circle cx="12" cy="12" r="2"/>',
    home: '<path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V21h14V9.5"/><path d="M10 21v-6h4v6"/>',
    "git-branch": '<circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="6" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/><path d="M6 9v6"/>',
    container: '<path d="M21 8l-9-5-9 5v8l9 5 9-5z"/><path d="M3 8l9 5 9-5"/><path d="M12 13v8"/>',
    eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/>',
    briefcase: '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M3 13h18"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    file: '<path d="M6 2h9l5 5v15H6z"/><path d="M14 2v6h6"/>',
    "file-text": '<path d="M6 2h9l5 5v15H6z"/><path d="M14 2v6h6"/><path d="M9 13h6M9 17h6"/>',
    chart: '<path d="M3 3v18h18"/><path d="M8 17v-5M13 17V7M18 17v-8"/>',
    clipboard: '<path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><rect x="8" y="2" width="8" height="4" rx="1"/>',
    pin: '<path d="M12 21s-7-5.8-7-11a7 7 0 0 1 14 0c0 5.2-7 11-7 11z"/><circle cx="12" cy="10" r="2.5"/>',
    ruler: '<path d="M3 17.2L17.2 3 21 6.8 6.8 21z"/><path d="M8 16l1.5 1.5M11 13l1.5 1.5M14 10l1.5 1.5M17 7l1.5 1.5"/>',
    book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V2H6.5A2.5 2.5 0 0 0 4 4.5z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/>',
    "book-open": '<path d="M2 4h6a4 4 0 0 1 4 4v13a3 3 0 0 0-3-3H2z"/><path d="M22 4h-6a4 4 0 0 0-4 4v13a3 3 0 0 1 3-3h7z"/>',
    edit: '<path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/>',
    refresh: '<path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/>',
    plug: '<path d="M9 7V2M15 7V2"/><path d="M6 7h12v4a6 6 0 0 1-12 0z"/><path d="M12 17v5"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.5.5l2-2a5 5 0 0 0-7-7l-1 1"/><path d="M14 11a5 5 0 0 0-7.5-.5l-2 2a5 5 0 0 0 7 7l1-1"/>',
    flame: '<path d="M12 2c1 3-2 4.5-2 8a2.5 2.5 0 0 0 5 .5C17 12 19 13 19 16a7 7 0 0 1-14 0c0-5 4-6.5 7-14z"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
    trash: '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M6 6l1 15h10l1-15"/><path d="M10 11v6M14 11v6"/>',
    message: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    launch: '<path d="M5 19L19 5"/><path d="M8 5h11v11"/>',
    signal: '<rect x="8" y="2" width="8" height="20" rx="4"/><circle cx="12" cy="7" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="12" cy="17" r="1.6"/>',
    blocked: '<circle cx="12" cy="12" r="9"/><path d="M5.5 5.5l13 13"/>',
    cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    compass: '<circle cx="12" cy="12" r="9"/><path d="M15.5 8.5l-2 5-5 2 2-5z"/>',
    code: '<path d="M8 6L2 12l6 6M16 6l6 6-6 6"/>',
    save: '<path d="M5 3h11l3 3v15H5z"/><path d="M8 3v5h7V3"/><path d="M8 21v-7h8v7"/>',
  };

  function svgIcon(name, cls) {
    const body = ICON_PATHS[name];
    if (!body) return "";
    return `<svg class="icon${cls ? " " + cls : ""}" aria-hidden="true" focusable="false" `
      + `viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" `
      + `stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
  }

  // Legacy keyed lookups (ICONS[c.icon] in charts/steps) keep working.
  const ICONS = {};
  Object.keys(ICON_PATHS).forEach((name) => { ICONS[name] = svgIcon(name); });
  // The dashboard's category chips call the globe "route".
  ICONS.route = svgIcon("globe");

  let payload = null;
  let lastQuery = null;
  let lastJobId = null;
  let backendConnected = false;
  let backendChecked = false;
  // Latest /api/health payload: what the engine advertises (AST parser,
  // runtime evidence availability) is what the console capability chips show.
  let lastHealth = null;
  // The most recent analysis the user asked for. When the hosted page cannot
  // reach the engine (browsers block https → http://127.0.0.1), this travels
  // inside the handoff link so the local dashboard can fill in every setting
  // — URL/code/files, profile, depth, cap, workers — and start the scan.
  let currentScanRequest = null;
  let pendingScanTransfer = null;
  let transferPrompted = false;
  // Progress-display state shared by the poll loop and the client-side
  // ticker. The engine only advances `elapsed_ms` / `since_update_ms` when it
  // emits an event, so a long quiet stage (one big bundle being parsed) would
  // otherwise show a frozen clock — the exact "is it stuck?" moment. The
  // ticker extrapolates those two timestamps between polls so the clock and
  // the "last update … ago" readout keep moving even while the engine is
  // silent, and it stops the moment the engine re-reports.
  let lastJobSnapshot = null;
  let lastRenderAt = 0;
  let progressTicker = null;
  // Optimistic cancellation: set the instant the user clicks Cancel, before
  // (and regardless of) the engine acknowledging it, so the UI flips to
  // "Canceling…" immediately instead of waiting for the next poll.
  let cancelRequested = false;
  let cancelRequestedAt = 0;
  // The scan's recent events, in order, for the activity log.
  let activityLog = [];

  /* API base: same origin locally, or a hosted Python backend on Pages. */
  function apiBase() {
    return (window.SCRIPTSENTRY_API || "").replace(/\/+$/, "");
  }

  function apiUrl(path) {
    return `${apiBase()}${path.startsWith("/") ? path : `/${path}`}`;
  }

  function sameOriginEngine() {
    try { return new URL(apiBase() || location.origin, location.href).origin === location.origin; }
    catch { return false; }
  }

  function apiToken() {
    // Reuse assessment pairing only for this origin, never a remote override.
    const shared = sameOriginEngine() ? sessionStorage.getItem("scriptsentry_token") : "";
    return String(window.SCRIPTSENTRY_API_TOKEN || shared || sessionStorage.getItem("scriptsentry_engine_token") || "").trim();
  }

  /* Hosted (GitHub Pages) vs local engine page.
   *
   * This distinction is the whole reason the setup dialog exists, and getting
   * it wrong is what made pairing look broken: a page served over HTTPS from
   * github.io CANNOT talk to `http://127.0.0.1:8000` at all.  Browsers block
   * the request as *mixed content* before it ever reaches the engine, so the
   * pairing token is never even presented — no token, however correct, can
   * make that fetch succeed.  The honest answer is to send the user to the
   * dashboard the engine itself serves, where the token is already applied.
   */
  function isLocalPage() {
    return /^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|::1)$/.test(window.location.hostname || "");
  }

  // True when this page is HTTPS but the configured engine is plain HTTP —
  // the exact combination browsers refuse to connect.
  function isMixedContentBlocked() {
    if (window.location.protocol !== "https:") return false;
    const base = apiBase();
    if (!base) return false; // same-origin: nothing to block
    return /^http:\/\//i.test(base);
  }

  // Where the user should actually be to run a scan.
  function localDashboardUrl() {
    const base = apiBase() || "http://127.0.0.1:8000";
    return base.replace(/\/+$/, "") + "/";
  }

  /* ---- Scan hand-off (hosted page → the engine's own dashboard) ----
   *
   * A github.io page physically cannot call http://127.0.0.1 (mixed content).
   * Until the request itself travelled with the user, "open the local
   * dashboard" meant re-typing the URL and re-setting every scan option there.
   * The pending request is now serialized into the link's #scan= fragment —
   * fragments stay in the browser and are never sent to any server — and the
   * local page picks it up, fills the form and starts the scan.
   */
  function toB64Url(text) {
    const bytes = new TextEncoder().encode(text);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromB64Url(text) {
    let normalized = text.replace(/-/g, "+").replace(/_/g, "/");
    while (normalized.length % 4) normalized += "=";
    const bin = atob(normalized);
    return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  }

  // Upper bound for a transferable request. Fragments of a few MB are fine in
  // every modern browser, but pasted code is capped by the engine at 5 MB and
  // uploads at 3 MB each — keep the link comfortably inside both limits.
  const HANDOFF_LIMIT = 2 * 1024 * 1024;

  function buildHandoffUrl() {
    const base = localDashboardUrl();
    if (!currentScanRequest) return base;
    try {
      const encoded = toB64Url(JSON.stringify(currentScanRequest));
      if (encoded.length > HANDOFF_LIMIT) {
        // Too big to carry (large upload): still hand off, minus the bodies.
        const slim = currentScanRequest.mode === "files"
          ? { mode: "files", files: [], tooLarge: true,
              names: (currentScanRequest.files || []).map((f) => f.filename) }
          : { mode: currentScanRequest.mode, tooLarge: true };
        return `${base}#scan=${toB64Url(JSON.stringify(slim))}`;
      }
      return `${base}#scan=${encoded}`;
    } catch {
      return base;
    }
  }

  function sanitizeScanRequest(req) {
    if (!req || typeof req !== "object") return null;
    const clamp = (value, lo, hi, dflt) => {
      const n = parseInt(value, 10);
      return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : dflt;
    };
    if (req.tooLarge) {
      // Bodies did not fit; just pre-select the right input mode.
      return { mode: req.mode, tooLarge: true, names: Array.isArray(req.names) ? req.names.map(String).slice(0, 50) : [] };
    }
    if (req.mode === "url") {
      if (!isValidHttpUrl(req.url)) return null;
      return {
        mode: "url",
        url: String(req.url),
        profile: ["fast", "balanced", "strict"].includes(req.profile) ? req.profile : "balanced",
        max_depth: clamp(req.max_depth, 1, 10, 5),
        max_files: clamp(req.max_files, 1, 1000, 50),
        max_workers: clamp(req.max_workers, 1, 32, 6),
      };
    }
    if (req.mode === "code" && typeof req.code === "string" && req.code.trim()) {
      if (req.code.length > HANDOFF_LIMIT) return null;
      const filename = String(req.filename || "inline.js").replace(/\x00/g, "").slice(0, 240) || "inline.js";
      return { mode: "code", code: req.code, filename };
    }
    if (req.mode === "files" && Array.isArray(req.files)) {
      const files = req.files
        .filter((f) => f && typeof f.filename === "string" && typeof f.code === "string" && f.code.trim())
        .slice(0, 50)
        .map((f) => ({ filename: String(f.filename).slice(0, 240), code: f.code }));
      if (!files.length) return null;
      return { mode: "files", files };
    }
    return null;
  }

  function parseScanTransfer() {
    if (!/^#scan=/.test(location.hash)) return null;
    try {
      return sanitizeScanRequest(JSON.parse(fromB64Url(location.hash.slice(6))));
    } catch {
      return null;
    }
  }

  function authHeaders() {
    const token = apiToken();
    return token ? { "X-ScriptSentry-Token": token } : {};
  }

  function setApiToken(value) {
    const token = String(value || "").trim();
    if (token) {
      sessionStorage.setItem("scriptsentry_engine_token", token);
      window.SCRIPTSENTRY_API_TOKEN = token;
      if (sameOriginEngine()) sessionStorage.setItem("scriptsentry_token", token);
    } else {
      sessionStorage.removeItem("scriptsentry_engine_token");
      window.SCRIPTSENTRY_API_TOKEN = "";
      if (sameOriginEngine()) sessionStorage.removeItem("scriptsentry_token");
    }
    backendChecked = false;
  }

  /* Backend liveness + privacy gate
   *
   * The status is rendered in two places (the header pill and the setup
   * dialog).  The dot is a real animated element (pulsing core + expanding
   * ring) so an offline engine is obvious at a glance, and the state is also
   * carried by a class for colour/aria, never by a static emoji.
   */
  const ENGINE_STATE_CLASS = {
    offline: "is-offline",
    checking: "is-checking",
    online: "is-online",
  };

  function setEngineStatus(state, text) {
    const stateClass = ENGINE_STATE_CLASS[state] || "is-online";
    const label = text || "Local engine offline — view the setup guide";
    [
      ["#engine-dot", "#engine-status-text"],
      ["#engine-dot-modal", "#engine-status-text-modal"],
    ].forEach(([dotSel, labelSel]) => {
      const dot = $(dotSel);
      const textNode = $(labelSel);
      if (dot) dot.className = `pulse-dot ${stateClass}`;
      if (textNode) textNode.textContent = label;
    });
    const pill = $("#engine-status");
    if (pill) {
      pill.className = `engine-pill ${stateClass}`;
      pill.setAttribute("aria-label", `Local engine status: ${label}. Click to open the setup guide.`);
    }
    const aside = $("#engine-status-aside");
    if (aside) aside.className = `aside-status ${stateClass}`;
  }

  async function checkBackend() {
    // Don't pretend to "check" something the browser will never let us reach.
    if (isMixedContentBlocked()) {
      backendConnected = false;
      backendChecked = true;
      setEngineStatus("offline", "Open the engine's own dashboard — this hosted page can't reach it");
      showHostedHandoff();
      return false;
    }
    setEngineStatus("checking", "Checking local engine…");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      const res = await fetch(apiUrl("/api/health"), { cache: "no-store", signal: controller.signal });
      if (res.ok) {
        const health = await res.json().catch(() => ({}));
        let paired = !health.auth_required;
        if (health.auth_required && apiToken()) {
          const probe = await fetch(apiUrl("/api/history?limit=1"), { headers: authHeaders(), cache: "no-store", signal: controller.signal });
          paired = probe.ok;
        }
        if (!paired) {
          backendConnected = false;
          backendChecked = true;
          lastHealth = health;
          renderConsoleCaps();
          setEngineStatus("checking", "Engine online · pairing required");
          return false;
        }
        backendConnected = true;
        backendChecked = true;
        lastHealth = health;
        renderConsoleCaps();
        setEngineStatus("online", "Local engine connected · private analysis ready");
        // A scan handed off from the hosted page can start as soon as the
        // engine answers (a token stored in this tab counts as paired).
        maybeRunPendingTransfer();
        return true;
      }
      throw new Error("health not ok");
    } catch {
      backendConnected = false;
      backendChecked = true;
      lastHealth = null;
      renderConsoleCaps();
      setEngineStatus("offline", "Local engine offline — view the setup guide");
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  /* One short line, not another option: tells the visitor what the engine
   * will do automatically so the optional features are never a surprise.
   * The dashboard never calls an AI model, so that chip is static copy.
   * Before pairing, the strip says exactly what a first-time visitor needs
   * to know and opens the setup guide on click. */
  function renderConsoleCaps() {
    const strip = $("#console-caps");
    if (!strip) return;
    const cap = $("#cap-runtime");
    if (!cap) return;
    if (!backendConnected || !lastHealth) {
      strip.hidden = false;
      cap.innerHTML = svgIcon("plug") + (lastHealth ? " Engine is running — pair it in Engine setup" : " Start the engine first — see the 2-minute guide");
      cap.classList.add("is-off");
      cap.title = "This page is only the interface. The actual scanner runs on YOUR machine. Click for the setup guide: download one file, run one command, paste the token it prints.";
      if (!cap.dataset.wired) {
        cap.dataset.wired = "1";
        cap.addEventListener("click", () => {
          if (!backendConnected) openPrivacyModal();
        });
      }
      return;
    }
    strip.hidden = false;
    const rt = lastHealth.runtime_evidence || {};
    if (rt.enabled && rt.playwright) {
      cap.innerHTML = svgIcon("monitor") + " Runtime: on for URL scans";
      cap.classList.remove("is-off");
      cap.title = "URL scans are watched by a local headless browser — network, DOM sinks, eval, storage keys, runtime-loaded scripts. Pasting or uploading code stays static. Enabled automatically; no toggle needed.";
    } else {
      cap.innerHTML = svgIcon("blocked") + " Runtime: static only";
      cap.classList.add("is-off");
      cap.title = "Playwright/Chromium is not installed on this machine (or runtime evidence is disabled). URL scans still work; the Runtime tab will say why. Install with: python -m playwright install chromium";
    }
  }

  /* The engine is often started *after* this page is opened, so keep
   * re-checking while it is unreachable (and stop once it answers). */
  let enginePollTimer = null;

  function stopEnginePoll() {
    if (enginePollTimer) {
      clearInterval(enginePollTimer);
      enginePollTimer = null;
    }
  }

  function scheduleEnginePoll() {
    stopEnginePoll();
    if (backendConnected) return;
    // Polling a blocked origin only spams the console with mixed-content errors.
    if (isMixedContentBlocked()) return;
    enginePollTimer = setInterval(async () => {
      if (document.hidden || backendConnected) return;
      await checkBackend();
      if (backendConnected) stopEnginePoll();
    }, 8000);
  }

  async function ensureBackend() {
    if (backendChecked && backendConnected) return true;
    const ok = await checkBackend();
    if (!ok) openPrivacyModal();
    return ok;
  }

  /* Replace the "paste a token here" promise with the truth when this page
   * physically cannot reach the engine.  Pairing controls are hidden (they
   * cannot work) and the engine's own dashboard link takes their place —
   * carrying the pending scan request so nothing has to be re-entered. */
  function showHostedHandoff() {
    const aside = $(".modal-col-aside");
    if (!aside || aside.dataset.handoff === "1") return;
    aside.dataset.handoff = "1";

    const url = buildHandoffUrl();
    const title = $(".aside-title");
    if (title) title.textContent = "Open your local dashboard";

    // The pairing field/blurb can't do anything from here — remove the offer.
    aside.querySelectorAll(".field-label, .token-field, .js-pairing-copy").forEach((el) => {
      el.hidden = true;
    });

    // One honest sentence about pairing: the local dashboard asks for the
    // token once — it is printed in the terminal where the engine runs.
    const carriedNote = currentScanRequest
      ? `<p class="modal-note" style="margin:0 0 10px">${svgIcon("check")} Your scan travels with that link — the local page fills in `
        + `${currentScanRequest.mode === "url" ? "the target URL and scan settings"
            : currentScanRequest.mode === "files" ? "your uploaded files"
            : "your pasted code"} automatically and starts right after pairing.</p>`
      : "";
    const note = document.createElement("div");
    note.className = "handoff-note";
    note.innerHTML =
      `<p class="modal-note warning" style="margin:0 0 10px">` +
      `Your browser blocks this <b>https://</b> page from calling the engine at ` +
      `<code>${escapeHtml(localDashboardUrl())}</code> (<b>mixed content</b>). That's a browser rule, ` +
      `not a token problem — pasting the pairing token here can't fix it.</p>` +
      carriedNote +
      `<p class="modal-note" style="margin:0 0 12px">The engine serves the <b>same dashboard</b> itself. `
      + `Open it, then paste the <b>pairing token</b> once when it asks — the token is printed in the `
      + `terminal where the engine is running:</p>` +
      `<a class="btn" id="open-local-dashboard" href="${escapeHtml(url)}" target="_blank" rel="noopener">` +
      `${svgIcon("launch")} Open ${escapeHtml(localDashboardUrl())}</a>`;

    const status = $("#engine-status-aside");
    if (status) aside.insertBefore(note, status);
    else aside.appendChild(note);

    // "Retry Connection" would just re-fail; point it at the dashboard too.
    const retry = $("#retry-backend");
    if (retry) retry.hidden = true;
  }

  function openPrivacyModal() {
    const modal = $("#privacy-modal");
    if (!modal) return;
    modal.hidden = false;
    document.body.classList.add("modal-open");
    // Live storage facts, refreshed every time the dialog opens (no-op on
    // pages without the Data & storage panel).
    refreshStoragePanel();
    if (isMixedContentBlocked()) {
      showHostedHandoff();
      const link = $("#open-local-dashboard");
      if (link) setTimeout(() => link.focus({ preventScroll: true }), 40);
      return;
    }
    // Focus the least destructive control that is always useful here.
    const target = apiToken() ? $("#retry-backend") : $("#engine-token");
    if (target && typeof target.focus === "function") {
      setTimeout(() => target.focus({ preventScroll: true }), 40);
    }
  }

  function showConnectionError(error) {
    const node = $("#connection-error");
    if (node) {
      node.textContent = error && error.message ? error.message : "The engine request failed.";
      node.hidden = false;
    }
  }

  // Decide whether a failure is an engine connection/pairing problem (which
  // should open the setup modal) or an actual analysis rejection (invalid
  // target, private URL, scan error) which should surface inline instead.
  function isConnectionFailure(error) {
    const msg = String((error && error.message) || "").toLowerCase();
    if (msg.includes("unreadable response") || msg.includes("failed to fetch") ||
        msg.includes("networkerror") || msg.includes("load failed")) {
      return true;
    }
    // 401/403 pairing/origin issues are connection/setup problems.
    if (msg.includes("pairing") || msg.includes("token") || msg.includes("origin") ||
        msg.includes("401") || msg.includes("403")) {
      return true;
    }
    return false;
  }

  // Show an analysis failure inline (URL tab) or as a console error, and only
  // open the setup modal when the engine itself is unreachable/unpaired.
  async function handleAnalysisError(error, { urlMode } = {}) {
    const msg = (error && error.message) || "Analysis failed.";
    // A cancel is the user's own action, not a failure — report it without
    // error styling (and without painting the input red).
    const canceled = /cancel/i.test(msg);
    setEngineStatus("checking", msg);
    if (isConnectionFailure(error)) {
      showConnectionError(error);
      openPrivacyModal();
      return;
    }
    // The engine responded but rejected/failed the analysis — show inline.
    closePrivacyModal();
    if (urlMode) {
      setFieldError("#url-input", "#url-error", msg, { neutral: canceled });
    } else {
      setFieldError("#code-input", "#code-error", msg, { neutral: canceled });
    }
  }

  function closePrivacyModal() {
    const modal = $("#privacy-modal");
    if (modal) modal.hidden = true;
    document.body.classList.remove("modal-open");
    const node = $("#connection-error");
    if (node) node.hidden = true;
  }

  /* Force-download the one-file launcher.
   *
   * A plain `<a href="https://raw.githubusercontent.com/…" download>` does NOT
   * download: browsers ignore the `download` attribute for cross-origin
   * targets, so the file opens in a tab instead.  Fetching the text and saving
   * it through a same-origin blob URL is what actually produces a download.
   */
  function saveBlob(blob, filename) {
    const href = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.download = filename;
    anchor.rel = "noopener";
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    // Give the browser a moment to start the download before releasing it.
    setTimeout(() => URL.revokeObjectURL(href), 30000);
  }

  async function downloadLauncher(btn) {
    if (!btn || btn.disabled) return;
    const url = String(btn.getAttribute("data-download") || "").trim();
    const filename = String(btn.getAttribute("data-filename") || "scriptsentry.py").trim();
    const hint = btn.parentElement ? btn.parentElement.querySelector(".download-hint") : null;
    const original = btn.textContent;
    if (!url) return;

    btn.disabled = true;
    btn.textContent = "⏳ Downloading…";
    if (hint) hint.textContent = "";

    try {
      const res = await fetch(url, { mode: "cors", cache: "no-store", credentials: "omit" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      if (!text.trim()) throw new Error("empty file");
      saveBlob(new Blob([text], { type: "text/x-python;charset=utf-8" }), filename);
      if (hint) hint.textContent = `${svgIcon("check")} Downloaded ${filename}`;
      btn.innerHTML = svgIcon("check") + " Downloaded";
    } catch {
      // Last resort: open it so the user can still save it manually.
      if (hint) hint.innerHTML = svgIcon("alert") + " Couldn't save automatically — opened in a new tab.";
      window.open(url, "_blank", "noopener,noreferrer");
    } finally {
      setTimeout(() => {
        btn.textContent = original;
        btn.disabled = false;
      }, 1800);
    }
  }

  /* ---------------- Scroll experience ---------------- */

  const REVEAL_SELECTOR = [
    ".section-head",
    ".feature-card",
    ".step-card",
    ".notice-card",
    ".trust-row",
    ".setup-card",
    ".connect-card",
    ".console",
    ".tool-hero",
    ".footer-brand",
    ".footer-col",
  ].join(", ");

  // Reveal blocks as they scroll into view (once, then stop observing).
  function initReveal() {
    const nodes = $$(REVEAL_SELECTOR);
    if (!nodes.length) return;

    if (!("IntersectionObserver" in window) ||
        window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      nodes.forEach((el) => el.classList.add("is-visible"));
      return;
    }

    nodes.forEach((el) => {
      // Stagger siblings so a grid of cards cascades instead of popping.
      const siblings = Array.from(el.parentElement ? el.parentElement.children : []);
      const index = Math.max(0, siblings.indexOf(el));
      el.style.setProperty("--reveal-delay", `${Math.min(index, 7) * 70}ms`);
    });

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        });
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.08 },
    );

    nodes.forEach((el) => {
      // Anything already on screen at load reveals immediately.
      const box = el.getBoundingClientRect();
      if (box.top < window.innerHeight * 0.9) el.classList.add("is-visible");
      else observer.observe(el);
    });
  }

  // Thin progress bar under the sticky header.
  /* The sticky header sits over the page content, so once the page scrolls it
   * needs a solid background and a shadow to stay legible against whatever
   * passes underneath. The translucent blur alone is not enough over bright
   * cards. A class toggle (not an inline style) keeps it in the stylesheet. */
  function initStickyHeader() {
    const header = $("#site-header");
    if (!header) return;
    let queued = false;
    const apply = () => {
      queued = false;
      header.classList.toggle("is-stuck", window.scrollY > 8);
    };
    window.addEventListener("scroll", () => {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(apply);
    }, { passive: true });
    apply();
  }

  // The footer "view the setup guide" link should open the dialog that
  // actually contains the guide, not just scroll near it.
  function initSetupLinks() {
    $$(".js-open-setup").forEach((link) => {
      link.addEventListener("click", (event) => {
        // Only hijack it on pages that have the dialog; otherwise let the
        // href do its normal cross-page navigation.
        if (!$("#privacy-modal")) return;
        event.preventDefault();
        openPrivacyModal();
      });
    });
  }

  function initScrollProgress() {
    const bar = $("#scroll-progress");
    if (!bar) return;
    let queued = false;
    const update = () => {
      queued = false;
      const doc = document.documentElement;
      const max = doc.scrollHeight - window.innerHeight;
      const ratio = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
      bar.style.transform = `scaleX(${ratio})`;
    };
    window.addEventListener("scroll", () => {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(update);
    }, { passive: true });
    window.addEventListener("resize", update, { passive: true });
    update();
  }

  // Highlight the nav link for whichever section is on screen.
  function initNavSpy() {
    const links = $$('.site-nav a[href^="#"]');
    if (!links.length || !("IntersectionObserver" in window)) return;
    const byId = new Map();
    links.forEach((link) => {
      const target = document.getElementById(link.getAttribute("href").slice(1));
      if (target) byId.set(target, link);
    });
    if (!byId.size) return;

    const current = $("#nav-current");
    const setActive = (link) => {
      links.forEach((l) => {
        const on = l === link;
        l.classList.toggle("is-active", on);
        if (on) l.setAttribute("aria-current", "true");
        else l.removeAttribute("aria-current");
      });
      // "You are here" label for narrow screens, where the nav is collapsed.
      if (current) current.textContent = link ? link.textContent.trim() : "Overview";
    };
    if (current) current.textContent = "Overview";

    const observer = new IntersectionObserver((entries) => {
      const visible = entries
        .filter((e) => e.isIntersecting)
        .sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
      if (visible && byId.has(visible.target)) setActive(byId.get(visible.target));
    }, { rootMargin: "-25% 0px -60% 0px", threshold: [0.01, 0.25, 0.6] });

    byId.forEach((_, section) => observer.observe(section));
  }

  /* Shared page chrome: setup modal, engine pill, launcher downloads. */
  function initChrome() {
    $$(".js-download-launcher").forEach((btn) => {
      btn.addEventListener("click", () => downloadLauncher(btn));
    });

    const pill = $("#engine-status");
    if (pill) pill.addEventListener("click", openPrivacyModal);

    const heroSetup = $("#hero-setup");
    if (heroSetup) heroSetup.addEventListener("click", openPrivacyModal);

    // Demo report: renders a real engine report for a labelled example
    // bundle through the exact same pipeline a live scan uses. This is how
    // a first-time visitor on the hosted page sees the product before
    // installing anything -- and it can never advertise detections the
    // engine does not actually make, because the payload is generated by
    // the engine itself (tools/build_demo_payload.py).
    const demoBtn = $("#demo-report");
    if (demoBtn) demoBtn.addEventListener("click", () => {
      const show = () => {
        const demo = window.SS_DEMO_REPORT;
        if (!demo || !demo.summary) {
          showTransferNote("The demo report could not be loaded.", true);
          return;
        }
        payload = demo;
        renderDashboard();
        updateRescanButton();  // the demo is not re-runnable: hide the rescan affordance
        const results = $("#results");
        if (results) results.scrollIntoView({ behavior: "smooth", block: "start" });
      };
      if (window.SS_DEMO_REPORT) return show();
      const script = document.createElement("script");
      script.src = "../demo/report.js";
      script.onload = show;
      script.onerror = () => showTransferNote("The demo report could not be loaded.", true);
      document.head.appendChild(script);
    });

    const closeX = $("#close-modal-x");
    if (closeX) closeX.addEventListener("click", closePrivacyModal);

    // Clicking the dimmed backdrop also closes the dialog.
    const modal = $("#privacy-modal");
    if (modal) {
      modal.addEventListener("mousedown", (event) => {
        if (event.target === modal) closePrivacyModal();
      });
    }

    // Smooth in-page scrolling for the header / footer navigation.
    $$('a[href^="#"]').forEach((link) => {
      link.addEventListener("click", (event) => {
        const id = link.getAttribute("href").slice(1);
        if (!id) return;
        const target = document.getElementById(id);
        if (!target) return;
        event.preventDefault();
        target.scrollIntoView({ behavior: "smooth", block: "start" });
        if (history.replaceState) history.replaceState(null, "", `#${id}`);
      });
    });

    initReveal();
    initStickyHeader();
    initSetupLinks();
    initScrollProgress();
    initNavSpy();
    if (!document.body.classList.contains("workspace")) initMobileNav();
    initHelpTips();
  }

  /* ---------------- Help tooltips on touch ----------------
   * The tips are CSS-only on hover, which no phone has. Tap, click,
   * Enter and Space now toggle them, and a floating tip that would
   * hang off the edge of the viewport is nudged back into view.
   * (On touch/narrow screens CSS renders the tip inline instead, so
   * there is nothing to nudge and nothing that can clip.) */
  function initHelpTips() {
    const tips = $$(".help");
    if (!tips.length) return;

    // Matches the inline-expansion media query in styles.css.
    const inlineMode = window.matchMedia("(max-width: 700px), (pointer: coarse)");

    const closeAll = (except) => {
      tips.forEach((tip) => {
        if (tip !== except) {
          tip.classList.remove("is-open");
          tip.setAttribute("aria-expanded", "false");
        }
      });
    };

    // Keep a floating tip inside the viewport by shifting it sideways.
    const nudgeIntoView = (tip) => {
      if (inlineMode.matches) {
        tip.style.removeProperty("--tip-shift");
        return;
      }
      const width = parseFloat(getComputedStyle(tip, "::after").width) || 0;
      if (!width) return;
      const rect = tip.getBoundingClientRect();
      const center = rect.left + rect.width / 2;
      const margin = 10;
      const left = center - width / 2;
      const right = center + width / 2;
      let shift = 0;
      if (left < margin) shift = margin - left;
      else if (right > window.innerWidth - margin) shift = window.innerWidth - margin - right;
      tip.style.setProperty("--tip-shift", `${Math.round(shift)}px`);
    };

    tips.forEach((tip) => {
      // A disclosure, not a button-with-action, so the state is exposed.
      tip.setAttribute("role", "button");
      tip.setAttribute("aria-label", `What is this? ${tip.getAttribute("data-tip") || ""}`.trim());
      tip.setAttribute("aria-expanded", "false");

      const toggle = (event) => {
        if (event) event.preventDefault();
        const open = !tip.classList.contains("is-open");
        closeAll(tip);
        tip.classList.toggle("is-open", open);
        tip.setAttribute("aria-expanded", open ? "true" : "false");
        if (open) nudgeIntoView(tip);
      };

      tip.addEventListener("click", toggle);

      // Hover and keyboard focus show the tip through CSS alone; nudge it
      // back into the viewport at the same moment, or the first words of a
      // tip on a left-column field ("Profile ?") are clipped off-screen.
      tip.addEventListener("mouseenter", () => nudgeIntoView(tip));
      tip.addEventListener("focus", () => nudgeIntoView(tip));

      // A <span> does not fire click for Enter/Space the way a button
      // does, so keyboard activation is wired up explicitly.
      tip.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " " || event.key === "Spacebar") {
          toggle(event);
        }
      });

      // Blur closes a focus-opened tip; a tapped one stays until dismissed.
      tip.addEventListener("blur", () => {
        tip.classList.remove("is-open");
        tip.setAttribute("aria-expanded", "false");
      });
    });

    document.addEventListener("click", (event) => {
      if (!event.target.closest(".help")) closeAll(null);
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeAll(null);
    });

    // A tip measured at one width is wrong at another.
    window.addEventListener("resize", () => {
      tips.forEach((tip) => {
        tip.style.removeProperty("--tip-shift");
        tip.classList.remove("is-open");
        tip.setAttribute("aria-expanded", "false");
      });
    });
  }

  /* Below 1040px the section links collapse behind a menu button. Without
   * this a phone visitor could not reach any other part of the page. */
  function initMobileNav() {
    const header = $("#site-header");
    const toggle = $("#nav-toggle");
    const nav = $("#site-nav");
    if (!header || !toggle || !nav) return;

    const setOpen = (open) => {
      header.classList.toggle("nav-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      toggle.setAttribute("aria-label", open ? "Close Navigation Menu" : "Open Navigation Menu");
    };

    toggle.addEventListener("click", () => setOpen(!header.classList.contains("nav-open")));

    // Tapping a section link should navigate and get the menu out of the way.
    nav.addEventListener("click", (event) => {
      if (event.target.closest("a")) setOpen(false);
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && header.classList.contains("nav-open")) {
        setOpen(false);
        toggle.focus();
      }
    });

    document.addEventListener("click", (event) => {
      if (!header.contains(event.target)) setOpen(false);
    });

    // Leaving the collapsed layout with the menu open would strand it open.
    window.addEventListener("resize", () => {
      if (window.innerWidth > 1040) setOpen(false);
    });
  }

  async function retryBackend() {
    const field = $("#engine-token");
    if (field && field.value.trim()) setApiToken(field.value);
    const ok = await checkBackend();
    if (ok) closePrivacyModal();
  }

  /* ---- Picking up a scan handed off from the hosted page ---- */

  function selectInputPane(which) {
    // which: "url" | "paste" | "files"
    if (which === "url") {
      const tab = $('.tab[data-pane="url"]');
      if (tab) tab.click();
      return;
    }
    const codeTab = $('.tab[data-pane="code"]');
    if (codeTab) codeTab.click();
    const inline = $(`.inline-tab[data-input="${which === "files" ? "upload" : "paste"}"]`);
    if (inline) inline.click();
  }

  function showTransferNote(text, isWarning = false, allowHtml = false) {
    const node = $("#transfer-note");
    if (!node) return;
    // textContent by default: dynamic messages must never inject markup.
    // allowHtml is for static, engine-authored strings (icon + literal text).
    if (allowHtml) node.innerHTML = text;
    else node.textContent = text;
    node.classList.toggle("is-warn", !!isWarning);
    node.hidden = false;
    if (!isWarning) {
      setTimeout(() => { node.hidden = true; }, 15000);
    }
  }

  // Fill the console from a transferred request and start the scan the user
  // already launched on the hosted page. Runs only once, and only when the
  // engine is connected *and* paired (a token in this tab counts).
  async function maybeRunPendingTransfer() {
    if (!pendingScanTransfer || !backendConnected) return;
    const req = pendingScanTransfer;
    pendingScanTransfer = null;
    try {
      // An oversized request arrived without its bodies (the link budget was
      // exceeded). Pre-selecting the right tab is all we can honestly do —
      // filling the inputs with "undefined" would scan the wrong thing.
      if (req.tooLarge) {
        selectInputPane(req.mode === "url" ? "url" : req.mode === "files" ? "files" : "paste");
        const names = Array.isArray(req.names) && req.names.length
          ? ` Re-pick: ${req.names.join(", ")}.` : "";
        showTransferNote(
          "The hosted page could not fit this request inside the hand-off link (too large). "
          + "Please enter it again here." + names,
          true,
        );
        return;
      }
      if (req.mode === "url") {
        selectInputPane("url");
        $("#url-input").value = req.url;
        if (req.profile) $("#profile").value = req.profile;
        if (req.max_depth) $("#max-depth").value = String(req.max_depth);
        if (req.max_files) $("#max-files").value = String(req.max_files);
        if (req.max_workers) $("#workers").value = String(req.max_workers);
        showTransferNote(`${svgIcon("check")} Scan carried over from the hosted page — target ${req.url}. Starting…`);
        $("#console").scrollIntoView({ behavior: "smooth", block: "start" });
        await new Promise((r) => setTimeout(r, 400));
        await analyzeUrl();
      } else if (req.mode === "code") {
        selectInputPane("paste");
        $("#code-input").value = req.code;
        if (req.filename) $("#filename-input").value = req.filename;
        showTransferNote(svgIcon("check") + " Your pasted code was carried over from the hosted page. Starting…", false, true);
        $("#console").scrollIntoView({ behavior: "smooth", block: "start" });
        await new Promise((r) => setTimeout(r, 400));
        await analyzeCode();
      } else if (req.mode === "files") {
        selectInputPane("files");
        pendingFiles = req.files.map((f) => ({
          name: f.filename,
          size: new Blob([f.code]).size,
          content: f.code,
        }));
        updateFileList();
        showTransferNote(`${svgIcon("check")} ${req.files.length} file(s) carried over from the hosted page. Starting…`);
        $("#console").scrollIntoView({ behavior: "smooth", block: "start" });
        await new Promise((r) => setTimeout(r, 400));
        await analyzeFiles();
      }
    } catch (err) {
      showTransferNote(`Could not carry the scan over automatically: ${err && err.message ? err.message : err}`, true);
    }
  }

  /* ---------------- Core helpers ---------------- */

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  async function postJSON(url, data) {
    const res = await fetch(apiUrl(url), {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify(data),
    });
    let body;
    try {
      body = await res.json();
    } catch {
      throw new Error("The analysis engine returned an unreadable response.");
    }
    if (!res.ok || body.ok === false) {
      throw new Error(body.error || "Analysis failed with an unknown error.");
    }
    return body;
  }

  async function getJSON(url) {
    const res = await fetch(apiUrl(url), { cache: "no-store", headers: authHeaders() });
    let body;
    try {
      body = await res.json();
    } catch {
      throw new Error("The analysis engine returned an unreadable response.");
    }
    if (!res.ok || body.ok === false) {
      throw new Error(body.error || "Analysis failed with an unknown error.");
    }
    return body;
  }

  function formatBytes(value) {
    const n = Number(value || 0);
    if (!n) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v.toFixed(v >= 10 ? 0 : 1)} ${units[i]}`;
  }

  function formatDuration(ms) {
    const total = Math.max(0, Number(ms || 0));
    const s = Math.floor(total / 1000);
    const m = Math.floor(s / 60);
    return m > 0 ? `${m}m ${s % 60}s` : `${s}s`;
  }

  // Source-map chip text: distinguish "we found a reference" from "we
  // actually analyzed the original sources embedded in the map" — the latter
  // is where the accuracy upgrade lives.
  function sourceMapChipText(sm) {
    const count = sm.sources?.length || 0;
    if (sm.analyzed_sources > 0) {
      return `${count} source(s) · ${sm.analyzed_sources} analyzed · ${sm.sources_findings || 0} finding(s) from originals`;
    }
    if (sm.available) {
      return `${count} source(s) · ${sm.sources_content_count ? "contents found" : "no embedded contents"} · ${sm.analysis_note || ""}`;
    }
    return `${count} source(s) · reference unresolved`;
  }

  /* The scan runs as a pipeline (Recon -> Discover -> Download -> Normalize ->
   * Analyze -> Correlate -> Verify -> Report). Showing the stages tells you
   * what the engine is doing; a bare percentage never did. */
  function renderStages(job) {
    const host = $("#progress-stages");
    if (!host) return;
    const stages = Array.isArray(job.stages) ? job.stages : [];
    if (!stages.length) {
      host.innerHTML = "";
      host.hidden = true;
      return;
    }
    host.hidden = false;
    host.innerHTML = stages.map((stage) => {
      const state = stage.state === "active" ? "active" : (stage.state === "done" ? "done" : "pending");
      const mark = state === "done" ? "\u2713" : (state === "active" ? "\u25c9" : "\u25cb");
      return `<span class="progress-stage is-${state}" role="listitem" title="${escapeHtml(stage.description || "")}">`
        + `<span class="stage-mark" aria-hidden="true">${mark}</span>`
        + `${escapeHtml(stage.label || stage.key || "")}</span>`;
    }).join("");
  }

  // Record one engine message in the activity log. Consecutive duplicates are
  // merged (with a refreshed timestamp) so a scan re-reporting "Normalizing
  // 1/2 … 2/2" reads as movement, while a stuck stage shows only its last
  // concrete announcement instead of a wall of identical lines.
  function recordActivity(job) {
    const message = String((job && job.message) || "").trim();
    if (!message) return;
    const last = activityLog[activityLog.length - 1];
    if (last && last.message === message) {
      last.at = Date.now();
      return;
    }
    activityLog.push({ message, at: Date.now() });
    if (activityLog.length > 8) activityLog.shift();
  }

  function renderActivity(job) {
    const host = $("#progress-activity");
    if (!host) return;
    if (!activityLog.length) {
      host.hidden = true;
      host.innerHTML = "";
      return;
    }
    // The engine reports `started_at` as an epoch (seconds); accept an ISO
    // string too, and fall back to "now − elapsed" so the relative timestamps
    // are always anchored to the real scan start.
    let startAt = 0;
    if (typeof job.started_at === "number") {
      startAt = job.started_at * 1000;
    } else if (job.started_at) {
      startAt = Date.parse(job.started_at);
    }
    if (!startAt) startAt = Date.now() - Number(job.elapsed_ms || 0);
    host.hidden = false;
    host.innerHTML = activityLog.map((entry, i) => {
      const rel = Math.max(0, entry.at - startAt);
      const latest = i === activityLog.length - 1;
      return `<span class="activity-line${latest ? " is-latest" : ""}">`
        + `<span class="activity-time">+${formatDuration(rel)}</span> ${escapeHtml(entry.message)}</span>`;
    }).join("");
    // Keep the newest line in view.
    host.scrollTop = host.scrollHeight;
  }

  // The poll loop owns the snapshot; the ticker only extrapolates the two
  // wall-clock fields (elapsed / last-update) between polls. That way the
  // engine remains the source of truth and the clock never freezes during a
  // quiet stage.
  function renderProgress(job) {
    lastJobSnapshot = job;
    lastRenderAt = performance.now();
    recordActivity(job);
    drawProgress(job);
  }

  function tickProgress() {
    if (!lastJobSnapshot) return;
    const dt = Math.max(0, performance.now() - lastRenderAt);
    drawProgress({
      ...lastJobSnapshot,
      elapsed_ms: Number(lastJobSnapshot.elapsed_ms || 0) + dt,
      since_update_ms: Number(lastJobSnapshot.since_update_ms || 0) + dt,
    });
  }

  function drawProgress(job) {
    const text = $("#loading-text");
    const fill = $("#progress-fill");
    const stats = $("#progress-stats");
    if (!text || !fill || !stats) return;
    const pct = Math.max(0, Math.min(100, Number(job.percent || 0)));

    // A cancel is the user's own action. The instant it is requested (locally
    // or by the engine) the headline switches to "Canceling…" and stays there,
    // overriding late scan messages, until the poll loop receives the terminal
    // "canceled" status and hides the panel.
    const running = job.status === "running" || job.status === "queued";
    const canceling = (cancelRequested || job.canceling) && running;
    const panel = $("#loading");
    const cancelBtn = $("#cancel-scan");
    if (panel) panel.classList.toggle("is-canceling", canceling);
    if (cancelBtn) cancelBtn.disabled = canceling;
    if (canceling) {
      text.textContent = "Canceling scan — stopping the current work…";
    } else {
      text.textContent = job.message || (job.phase || "Working…");
    }
    fill.style.width = `${pct}%`;
    renderStages(job);
    renderActivity(job);

    // How long since the engine last reported?  A quiet stretch usually means
    // one big bundle is being parsed or beautified — normal work that simply
    // produces no events — while a *failed* poll means the engine is gone.
    // Show the age so "still working" and "lost contact" are distinguishable
    // at a glance instead of both looking like an endless spinner.
    const quietMs = running ? Math.max(0, Number(job.since_update_ms || 0)) : 0;
    const quiet = !canceling && quietMs >= QUIET_HINT_MS;
    if (panel) panel.classList.toggle("is-quiet", quiet);

    const hint = $("#progress-hint");
    if (hint) {
      if (canceling) {
        const since = Date.now() - (cancelRequestedAt || Date.now());
        hint.textContent = `Waiting for the engine to stop (${formatDuration(since)}). A large bundle may need a few seconds to wind down.`;
        hint.hidden = false;
      } else if (quiet && quietMs >= QUIET_STUCK_MS) {
        // Only after minutes of *total* silence (the engine now emits
        // in-file heartbeats, so quiet really means quiet) does cancel
        // become the suggested escape hatch — and even then the advice is to
        // check the engine's terminal first, since "stuck" and "working on a
        // very large bundle" look identical from the outside.
        hint.textContent = `No new updates for ${formatDuration(quietMs)} (elapsed ${formatDuration(job.elapsed_ms)}). `
          + "If the engine's own terminal shows no activity either, Cancel and re-run with a smaller Max files cap — partial results are not saved.";
        hint.hidden = false;
      } else if (quiet && quietMs >= QUIET_STALL_MS) {
        const stageNote = STAGE_QUIET_NOTES[job.stage || job.phase] || STAGE_QUIET_NOTES.analyze;
        const etaBit = job.eta_seconds != null
          ? ` About ${formatDuration(job.eta_seconds * 1000)} of work is estimated.`
          : "";
        hint.textContent = `${stageNote} No new updates for ${formatDuration(quietMs)}.${etaBit}`;
        hint.hidden = false;
      } else if (quiet) {
        // Explain *why* this stage is quiet before suggesting anything is wrong.
        const stageNote = STAGE_QUIET_NOTES[job.stage || job.phase] || STAGE_QUIET_NOTES.analyze;
        hint.textContent = stageNote;
        hint.hidden = false;
      } else if (running && Number(job.elapsed_ms || 0) >= LONG_SCAN_NOTE_MS) {
        hint.textContent = "Large targets can take several minutes. Keep this tab open, or Cancel to stop early — results are only written when the scan finishes.";
        hint.hidden = false;
      } else {
        hint.hidden = true;
      }
    }

    // An ETA is only as good as what the estimator knows. Early on (and in
    // long quiet stretches) the number comes from the workload model — the
    // files/bounds discovered by recon/download and the scan settings — and
    // it is labelled "estimating…" until the observed rate can back it up.
    const confidence = Number(job.eta_confidence || 0);
    let eta = "—";
    if (job.eta_seconds != null) {
      eta = confidence < 0.5 ? "estimating…" : `~${formatDuration(job.eta_seconds * 1000)} left`;
    }
    // `total` is the engine's current work estimate, not the file cap.
    const files = job.total ? `${job.files_scanned || 0}/${job.total}` : `${job.files_scanned || 0}`;
    const scanned = Number(job.bytes_scanned || 0);
    const bytesTotal = Number(job.total_bytes || 0);
    const bytesScanned = formatBytes(scanned);
    const bytesLabel = bytesTotal > scanned && scanned > 0
      ? `${bytesScanned} of ~${formatBytes(bytesTotal)}`
      : bytesScanned;
    const lastUpdate = running
      ? (quietMs >= 5000 ? `${formatDuration(quietMs)} ago` : "just now")
      : "—";
    stats.innerHTML = [
      ["stage", canceling ? "canceling" : (job.stage || job.phase || "queued")],
      ["files", files],
      ["bytes", bytesLabel],
      ["pct", `${pct.toFixed(0)}%`],
      ["elapsed", formatDuration(job.elapsed_ms)],
      ["eta", eta],
      ["last update", lastUpdate],
    ].map(([k, v]) => `<b>${escapeHtml(k)}</b>: ${escapeHtml(String(v))}`).join(" · ");
  }

  // Controls that must be unusable while a scan occupies the engine:
  // starting a second scan (the old code disabled the paste/URL buttons but
  // forgot "Analyze Files"), or exporting a report for a job that is still
  // running — the engine rejects that with 409, and the buttons should say
  // "wait" before the request is ever made.
  const SCAN_BUSY_SELECTORS = [
    "#analyze-code", "#analyze-url", "#analyze-files",
    "#export-html", "#export-txt", "#export-csv", "#export-sarif", "#export-json", "#export-openapi",
    // Data & storage controls: no destructive storage action may race a scan.
    "#storage-delete-all", "#storage-clear-browser", "#storage-export",
  ];

  function setScanBusy(busy) {
    SCAN_BUSY_SELECTORS.forEach((sel) => {
      const btn = $(sel);
      if (btn) btn.disabled = busy;
    });
    // Historical report views must not fight a live scan for the dashboard.
    document.querySelectorAll(".history-view, .storage-scan-view").forEach((btn) => { btn.disabled = busy; });
    document.querySelectorAll(".storage-scan-delete").forEach((btn) => { btn.disabled = busy; });
  }

  function showLoading(text) {
    const panel = $("#loading");
    if (panel) {
      panel.classList.add("show");
      panel.classList.remove("is-quiet");
      panel.classList.remove("is-canceling");
    }
    // New scan: reset the previous run's cancellation and activity state.
    cancelRequested = false;
    cancelRequestedAt = 0;
    lastJobSnapshot = null;
    lastRenderAt = 0;
    activityLog = [];
    const cancelBtn = $("#cancel-scan");
    if (cancelBtn) cancelBtn.disabled = false;
    $("#loading-text").textContent = text || "Analyzing…";
    setScanBusy(true);
    const activity = $("#progress-activity");
    if (activity) {
      activity.hidden = true;
      activity.innerHTML = "";
    }
    const stages = $("#progress-stages");
    if (stages) {
      stages.hidden = true;
      stages.innerHTML = "";
    }
    // Client-side clock: keeps "elapsed" and "last update … ago" moving while
    // the engine is quietly parsing one big bundle (it only advances those
    // fields when it emits an event).
    if (progressTicker) clearInterval(progressTicker);
    progressTicker = setInterval(tickProgress, 250);
  }

  function hideLoading() {
    if (progressTicker) {
      clearInterval(progressTicker);
      progressTicker = null;
    }
    lastJobSnapshot = null;
    lastRenderAt = 0;
    cancelRequested = false;
    cancelRequestedAt = 0;
    const panel = $("#loading");
    if (panel) {
      panel.classList.remove("show");
      panel.classList.remove("is-quiet");
      panel.classList.remove("is-canceling");
    }
    setScanBusy(false);
    const cancelBtn = $("#cancel-scan");
    if (cancelBtn) cancelBtn.disabled = false;
    const fill = $("#progress-fill");
    const stats = $("#progress-stats");
    const hint = $("#progress-hint");
    if (fill) fill.style.width = "0%";
    if (stats) stats.innerHTML = "";
    if (hint) {
      hint.hidden = true;
      hint.textContent = "";
    }
  }

  function animateNumber(el, target, suffix = "") {
    const start = 0;
    const duration = 900;
    const startTime = performance.now();
    function frame(now) {
      const p = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(start + (target - start) * eased) + suffix;
      if (p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  /* ---------------- Particle background ---------------- */

  function initParticles() {
    const canvas = $("#particles");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const colors = ["#22d3ee", "#38bdf8", "#a78bfa", "#f472b6"];
    let particles = [];
    let raf = 0;
    let w = 0;
    let h = 0;
    let dpr = 1;

    // Fewer, slower particles on a phone: a 90-particle animation loop
    // competes with the analyzer for the main thread on weak hardware.
    const budget = () => {
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return 0;
      const narrow = window.innerWidth < 640;
      return narrow ? 28 : 90;
    };

    function build() {
      w = window.innerWidth;
      h = window.innerHeight;
      // Size the backing store in device pixels, or the field looks
      // soft on every HiDPI phone and laptop screen.
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const count = Math.min(budget(), Math.floor(w / 16));
      particles = Array.from({ length: count }, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        r: Math.random() * 1.8 + 0.5,
        vx: (Math.random() - 0.5) * 0.28,
        vy: (Math.random() - 0.5) * 0.28,
        c: colors[Math.floor(Math.random() * colors.length)],
        a: Math.random() * 0.35 + 0.12,
      }));
    }

    function draw() {
      ctx.clearRect(0, 0, w, h);
      for (const p of particles) {
        ctx.beginPath();
        ctx.globalAlpha = p.a;
        ctx.fillStyle = p.c;
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0) p.x = w;
        if (p.x > w) p.x = 0;
        if (p.y < 0) p.y = h;
        if (p.y > h) p.y = 0;
      }
      ctx.globalAlpha = 1;
      raf = requestAnimationFrame(draw);
    }

    build();

    /* Rebuilding the field on every resize event is both wasteful and
     * visibly wrong on mobile: showing/hiding the URL bar fires resize
     * continuously as the page scrolls, which used to scatter every
     * particle back to a new random position. Width changes are the
     * only ones that actually require a rebuild, and they are debounced
     * so a drag-resize or a rotate settles first. */
    let resizeTimer = 0;
    let lastWidth = window.innerWidth;
    window.addEventListener("resize", () => {
      if (window.innerWidth === lastWidth) return; // height-only: URL bar
      lastWidth = window.innerWidth;
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(build, 180);
    });

    // Rotating a phone changes both axes and must not be debounced away
    // into a stretched canvas.
    window.addEventListener("orientationchange", () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(build, 260);
    });

    if (particles.length) draw();

    // Pause the loop when the tab is hidden.
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        cancelAnimationFrame(raf);
        raf = 0;
      } else if (!raf && particles.length) {
        draw();
      }
    });

    window.addEventListener("beforeunload", () => cancelAnimationFrame(raf));
  }

  /* ---------------- Tabs ---------------- */

  function initTabs() {
    $$(".tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        $$(".tab").forEach((t) => t.classList.remove("active"));
        tab.classList.add("active");
        const pane = tab.dataset.pane;
        $$(".pane").forEach((p) => p.classList.toggle("active", p.id === `pane-${pane}`));
      });
    });
  }

  /* ---------------- Analysis ---------------- */

  const SAMPLE = `// ScriptSentry sample bundle
const config = {
  apiUrl: "https://api.example.com/v1",
  apiKey: "AIzaSyB7X-Example-Key-12345678",
  secret: "sup3r-s3cr3t!!",
};

const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signature-here";

const key = EncryptionKey = "aVeryStrongEncryptionKey123!";
const iv = EncryptionIV = "1b2c3d4e5f6a7b8c";

async function loadProfile() {
  const resp = await fetch("/api/v1/profile", {
    headers: { Authorization: "Bearer " + token },
  });
  localStorage.setItem("auth", token);
  return resp.json();
}

function dangerous() {
  eval(userInput);
  document.getElementById("target").innerHTML = rawPayload;
}

CryptoJS.AES.encrypt(payload, key, { iv: iv, mode: CryptoJS.mode.CBC });
`;

  /* Poll /api/status until the job reaches a terminal state.
   *
   * The old loop threw "timed out while waiting for the local engine" after
   * 1200 polls (10 minutes flat) whether or not the engine was still making
   * progress — on a large target the dashboard declared failure while the
   * scan kept running. The rules now match reality:
   *   - No fixed wall-clock cap: a scan may take as long as the engine keeps
   *     answering and reporting. Real bundle-heavy sites need more than ten
   *     minutes; the engine, not the browser, decides when it is done.
   *   - Transient poll failures (a busy worker pool, laptop sleep, a dropped
   *     connection) are tolerated for a grace window before giving up.
   *   - A job id the engine no longer knows (server restarted) is reported
   *     as exactly that instead of a generic timeout.
   *   - Long silences are surfaced as "quiet since …" hints in the progress
   *     panel (see renderProgress), never as an error, because a silent
   *     minute while a large bundle is parsed is normal work. */
  const POLL_INTERVAL_MS = 500;
  const POLL_MAX_INTERVAL_MS = 4000;         // quiet-scan ceiling (visible tab)
  const POLL_MAX_HIDDEN_INTERVAL_MS = 10000; // hidden tab backs off further
  const POLL_FAILURE_GRACE_MS = 20000;   // tolerated loss of contact
  const QUIET_HINT_MS = 15000;           // no engine update → explain, don't panic
  const QUIET_STALL_MS = 2 * 60000;      // 2 min quiet → add elapsed/ETA context
  const QUIET_STUCK_MS = 6 * 60000;      // 6 min quiet → mention Cancel as an option
  const LONG_SCAN_NOTE_MS = 3 * 60000;   // gentle "big scans take a while" note

  /* Why a stage goes quiet, in one line each. Production JS is big: the
   * analyze stage is CPU-bound and one minified bundle can occupy a worker
   * for minutes without finishing, and the beautifier/verifier have their
   * own long, event-free stretches. The hint names the stage's cost *before*
   * it suggests anything is wrong — "cancel and retry with fewer workers"
   * after 90 seconds was advice for a problem that in most cases did not
   * exist, and "fewer workers" would not even speed up a single big file. */
  const STAGE_QUIET_NOTES = {
    recon: "Fetching the page (network-bound — slow sites, redirects or bot protection make this slower).",
    discover: "Resolving module and chunk references found inside the downloaded scripts.",
    download: "Downloading bundles from the target site (network-bound).",
    normalize: "Beautifying minified bundles — large production files take longer to reformat.",
    analyze: "Static-analysis passes (secrets, taint, AST, attack surface) run per script and stay quiet while one large bundle is processed — normal for production-size JS.",
    correlate: "De-duplicating and ranking findings across scripts.",
    verify: "A local headless browser is loading the page and recording runtime evidence.",
    report: "Assembling the report.",
  };

  async function pollJob(jobId) {
    const startedAt = performance.now();
    let lastGoodPoll = startedAt;
    let pollDelay = POLL_INTERVAL_MS;
    let lastSignature = "";
    while (true) {
      let status;
      try {
        status = await getJSON(`/api/status?job_id=${encodeURIComponent(jobId)}`);
        lastGoodPoll = performance.now();
      } catch (err) {
        const msg = String((err && err.message) || "");
        if (/unknown job/i.test(msg)) {
          throw new Error(
            "The engine no longer knows this scan job — server.py was probably restarted. Start the scan again.",
          );
        }
        if (performance.now() - lastGoodPoll > POLL_FAILURE_GRACE_MS) {
          throw new Error(
            `Lost contact with the local engine during the scan (${formatDuration(performance.now() - startedAt)} in). `
            + "Is server.py still running? Check its window for errors, then start the scan again.",
          );
        }
        await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
        continue;
      }
      const job = status && status.job;
      if (!job) {
        throw new Error(
          "The engine sent a status response without a job record — server.py was probably restarted. Start the scan again.",
        );
      }
      renderProgress(job);
      if (job.status === "done") return job;
      if (job.status === "error") throw new Error(job.error || "Analysis failed.");
      if (job.status === "canceled") throw new Error("Analysis canceled.");
      // Adaptive cadence. Progress that is visibly moving is polled fast
      // (500 ms) so the bar and messages feel live; a stage that reports the
      // same snapshot (one big bundle being analyzed) backs off gradually to
      // a few seconds — the engine's answer cannot have changed, and the
      // client-side ticker keeps the clocks moving between polls. Any change
      // snaps the cadence straight back to fast.
      const signature = [
        job.status, job.stage, job.message, job.percent, job.current,
        job.total, job.files_scanned, job.bytes_scanned, job.canceling,
      ].join("\u0001");
      if (signature !== lastSignature) {
        lastSignature = signature;
        pollDelay = POLL_INTERVAL_MS;
      } else {
        const ceiling = document.hidden ? POLL_MAX_HIDDEN_INTERVAL_MS : POLL_MAX_INTERVAL_MS;
        pollDelay = Math.min(Math.round(pollDelay * 1.7) || POLL_INTERVAL_MS, ceiling);
      }
      await new Promise((r) => setTimeout(r, pollDelay));
    }
  }

  async function cancelCurrentJob() {
    if (!lastJobId) return;
    // Optimistic: flip to "Canceling…" immediately (before the engine replies)
    // so the button feels alive even if the next poll is a half-second away.
    // The engine sets job.canceling on the next status snapshot; renderProgress
    // keeps the "Canceling…" headline from then on and disables the button.
    cancelRequested = true;
    cancelRequestedAt = Date.now();
    if (lastJobSnapshot) drawProgress(lastJobSnapshot);
    try {
      await postJSON("/api/cancel", { job_id: lastJobId });
    } catch (err) {
      // The engine may have already finished (or never existed); the poll loop
      // still owns the terminal state. Undo the optimistic flag so a transient
      // failure doesn't leave the panel stuck on "Canceling…".
      cancelRequested = false;
      showConnectionError(err);
    }
  }

  async function finishJob(jobId) {
    const data = await getJSON(`/api/result?job_id=${encodeURIComponent(jobId)}`);
    if (!data.ready) {
      throw new Error("The analysis is not ready yet.");
    }
    payload = data.payload;
    viewedScanNote = "";
    renderDashboard();
    renderHistoryChip();
    refreshHistory().catch(() => {});
    $("#results").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // ---------------- Scan history (local SQLite) ----------------

  let viewedScanNote = "";
  // Same list the storage panel renders, so deletions stay consistent with
  // what the history card shows without fetching twice.
  let lastHistoryScans = [];
  // Storage panel list mode: the history card fetches the newest 12; the
  // storage section can expand to the full retained history (server caps at
  // the newest 200) so "what this machine keeps" is inspectable in one place.
  let storageScansAll = false;
  let storageScansAllData = null;
  let lastStorageCount = 0;

  function renderHistoryChip() {
    const box = $("#history-diff");
    updateRescanButton();
    if (!box) return;
    const link = $("#history-storage-link");
    const h = payload && payload.history;
    if (!h || !h.previous_scan_id) {
      box.hidden = true;
      if (link) link.hidden = true;
      return;
    }
    // Counts first (immediate), then the finding-level revalidation summary
    // (verdicts, severity moves, coverage honesty) once it arrives.
    const parts = [];
    if (h.new_count) parts.push(`<strong>${h.new_count}</strong> new`);
    if (h.resolved_count) parts.push(`<strong>${h.resolved_count}</strong> resolved`);
    parts.push(`${h.unchanged_count || 0} unchanged`);
    box.innerHTML = `vs previous scan of this target: ${parts.join(" · ")}`;
    box.hidden = false;
    if (link) link.hidden = false;
    refreshRevalidation(h.previous_scan_id, h.scan_id);
  }

  /* Finding-level revalidation: what happened to the INITIAL findings on
     this re-scan — still there? worse? really fixed? Fetches the engine's
     comparison and renders the plain summary plus the top verdict rows. */
  async function refreshRevalidation(fromId, toId) {
    const box = $("#history-diff");
    if (!box || !fromId || !toId) return;
    try {
      const data = await getJSON(
        `/api/history/diff?from=${encodeURIComponent(fromId)}&to=${encodeURIComponent(toId)}`);
      const rv = data && (data.revalidation || data.diff);
      if (!rv || !Array.isArray(rv.summary_lines)) return;
      const verdictRows = (rv.verdicts || []).slice(0, 4).map((v) => {
        const label = { worsened: "▲ worse", persisted: "● still there", new: "＋ new",
                        improved: "▼ improved", resolved: "✓ no longer detected" }[v.verdict] || v.verdict;
        const change = v.change ? ` <i>(${escapeHtml(v.change)})</i>` : "";
        return `<div class="history-row"><span class="meta">${label}</span>` +
               `<span>${escapeHtml(v.title || v.finding_id)}${change}</span></div>`;
      }).join("");
      box.innerHTML = `revalidation vs previous scan:<br/>` +
        rv.summary_lines.map((l) => `<div>${escapeHtml(l)}</div>`).join("") +
        (verdictRows ? `<div style="margin-top:6px">${verdictRows}</div>` : "");
    } catch {
      /* The counts rendered above remain; revalidation is an enhancement. */
    }
  }

  /* "Scan again & compare": re-runs the last scan submitted from this tab
     (the request — URL with its settings, pasted code, or uploaded files —
     lives in memory) so the history chip can render the per-finding
     revalidation against the previous run of the same target. After a page
     reload the request is gone and the button honestly disappears: files
     cannot be re-scanned from history alone. */
  function updateRescanButton() {
    const btn = $("#rescan-compare");
    if (!btn) return;
    const demo = !!(payload && payload.meta && payload.meta.demo);
    btn.hidden = !(lastQuery && !viewedScanNote && !demo);
  }

  async function rescanAndCompare() {
    if (!lastQuery) return;
    const btn = $("#rescan-compare");
    if (btn) btn.disabled = true;
    if (!(await ensureBackend())) {
      if (btn) btn.disabled = false;
      return;
    }
    showLoading(lastQuery.mode === "url"
      ? "Re-scanning the target — stages below."
      : "Re-scanning the submitted files…");
    try {
      const data = await postJSON("/api/analyze", lastQuery);
      lastJobId = data.job_id;
      renderProgress(data.job || { percent: 0, message: "Starting…" });
      await pollJob(data.job_id);
      await finishJob(data.job_id);
    } catch (err) {
      await handleAnalysisError(err, { urlMode: lastQuery.mode === "url" });
    } finally {
      hideLoading();
      if (btn) btn.disabled = false;
    }
  }

  async function refreshHistory() {
    const list = $("#history-list");
    const card = $("#history-card");
    if (!list || !card) return;
    const data = await getJSON("/api/history?limit=12");
    const scans = Array.from(data.scans || []);
    lastHistoryScans = scans;
    if (!scans.length && !viewedScanNote) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    const note = $("#history-note");
    if (note) note.textContent = viewedScanNote || "";
    list.innerHTML = scans.map((s) => {
      const when = s.created_at ? new Date(s.created_at * 1000).toLocaleString() : "";
      const diff = s.diff && s.diff.previous_scan_id != null
        ? ` <span class="history-counts">+${s.diff.new_count || 0} / −${s.diff.resolved_count || 0}</span>`
        : "";
      const dur = s.duration_ms ? ` · ${(s.duration_ms / 1000).toFixed(1)}s` : "";
      return `<div class="history-row">` +
        `<span class="history-when">${escapeHtml(when)}</span>` +
        `<span class="history-target" title="${escapeHtml(s.target || "")}">${escapeHtml(s.target || s.mode || "")}</span>` +
        `<span class="meta">${s.files_total || 0} file(s)${dur} · ${s.findings_total || 0} finding(s)${diff}</span>` +
        (s.report_stored
          ? `<button class="btn ghost history-view" data-scan="${s.scan_id}">View</button>`
          : `<span class="meta">summary only</span>`) +
        `</div>`;
    }).join("");
    list.querySelectorAll(".history-view").forEach((btn) => {
      btn.addEventListener("click", () => viewHistoryScan(btn.dataset.scan, btn));
    });
  }

  async function viewHistoryScan(scanId, btn) {
    if (btn) btn.disabled = true;
    try {
      const data = await getJSON(`/api/history/${encodeURIComponent(scanId)}?include=payload`);
      if (!data.scan || !data.scan.payload) return;
      payload = data.scan.payload;
      const when = data.scan.created_at ? new Date(data.scan.created_at * 1000).toLocaleString() : "";
      viewedScanNote = `viewing scan #${data.scan.scan_id} from ${when} (start a new scan to return to live results)`;
      renderDashboard();
      const chip = $("#history-diff");
      if (chip) chip.hidden = true;
      updateRescanButton();
      refreshHistory().catch(() => {});
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function setFieldError(inputId, errorId, message, { neutral = false } = {}) {
    const err = $(errorId);
    const input = $(inputId);
    if (err) {
      err.textContent = message || "";
      err.hidden = !message;
      err.classList.toggle("is-neutral", neutral);
    }
    if (input) input.classList.toggle("input-invalid", !!message && !neutral);
    if (message && !neutral && input) {
      input.focus();
      input.setAttribute("aria-invalid", "true");
    } else if (input) {
      input.removeAttribute("aria-invalid");
    }
  }

  function isValidHttpUrl(value) {
    const v = String(value || "").trim();
    if (!v) return false;
    let u;
    try {
      u = new URL(v);
    } catch {
      return false;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    if (!u.hostname) return false;
    // No credentials allowed in the target URL.
    if (u.username || u.password) return false;
    return true;
  }

  async function analyzeCode() {
    const code = $("#code-input").value;
    if (!code.trim()) {
      setFieldError("#code-input", "#code-error", "Paste some JavaScript to analyze first.");
      return;
    }
    setFieldError("#code-input", "#code-error", "");
    // Build the request before the connectivity check so that, when the
    // hosted page hands off to the local dashboard, the exact analysis the
    // user asked for travels with the link.
    const query = {
      mode: "code",
      code,
      filename: $("#filename-input").value || "inline.js",
    };
    lastQuery = query;
    currentScanRequest = query;
    if (!(await ensureBackend())) return;
    showLoading("Analyzing JavaScript…");
    try {
      const data = await postJSON("/api/analyze", query);
      lastJobId = data.job_id;
      renderProgress(data.job || { percent: 0, message: "Starting…" });
      await pollJob(data.job_id);
      await finishJob(data.job_id);
    } catch (err) {
      await handleAnalysisError(err, { urlMode: false });
    } finally {
      hideLoading();
    }
  }

  async function analyzeUrl() {
    const rawUrl = $("#url-input").value.trim();
    setFieldError("#url-input", "#url-error", "");
    if (!rawUrl) {
      setFieldError("#url-input", "#url-error", "Enter a target URL to scan — for example https://example.com or a direct https://…/app.js link.");
      return;
    }
    if (!isValidHttpUrl(rawUrl)) {
      setFieldError(
        "#url-input", "#url-error",
        "That doesn't look like a valid http(s) URL. Use a full address such as https://example.com. Local/private addresses and URLs containing credentials are rejected.",
      );
      return;
    }
    const url = rawUrl;
    // Build the request before the connectivity check (see analyzeCode):
    // a hand-off to the local dashboard must carry the exact target settings.
    const query = {
      mode: "url",
      url,
      profile: $("#profile").value,
      max_depth: parseInt($("#max-depth").value, 10),
      max_files: parseInt($("#max-files").value, 10),
      max_workers: parseInt($("#workers").value, 10),
      timeout: 30,
    };
    lastQuery = query;
    currentScanRequest = query;
    if (!(await ensureBackend())) return;
    // Real stage messages take over from this line within ~200ms — the engine
    // reports recon/discover/download before the first poll lands.
    showLoading("Starting scan — the engine will report each stage below.");
    try {
      const data = await postJSON("/api/analyze", query);
      lastJobId = data.job_id;
      renderProgress(data.job || { percent: 0, message: "Starting…" });
      await pollJob(data.job_id);
      await finishJob(data.job_id);
    } catch (err) {
      await handleAnalysisError(err, { urlMode: true });
    } finally {
      hideLoading();
    }
  }


  /* ---------------- Data & storage trust panel ----------------
   *
   * The inventory /api/storage reports plus the destructive actions over it:
   * per-scan delete, delete-all, browser-data clearing and the JSON export.
   * Everything runs through the token-gated DELETE/GET surface; the UI only
   * ever asks for confirmation before touching anything.
   */

  function setStorageStatus(message) {
    const node = $("#storage-status");
    if (!node) return;
    node.textContent = message || "";
    node.hidden = !message;
    node.classList.toggle("is-neutral", !message || message.startsWith("✅"));
  }

  async function refreshStoragePanel() {
    const facts = $("#storage-facts");
    if (!facts) return;
    try {
      const data = await getJSON("/api/storage");
      renderStorageFacts(data.storage || {});
    } catch {
      facts.innerHTML = `<span class="storage-unknown">Engine not paired — storage facts appear once the engine is connected.</span>`;
    }
    renderStorageScans();
  }

  function renderStorageFacts(storage) {
    const facts = $("#storage-facts");
    if (!facts || !storage) return;
    lastStorageCount = storage.scan_count || 0;
    const row = (label, value) =>
      `<div class="storage-fact"><span class="storage-fact-label">${escapeHtml(label)}</span>` +
      `<span class="storage-fact-value">${value}</span></div>`;
    const when = (ts) => ts ? new Date(ts * 1000).toLocaleString() : "—";
    const disabled = storage.history_enabled === false;
    facts.innerHTML = [
      row("History", disabled ? "recording disabled" : "recording (SQLite, WAL)"),
      row("Database", disabled ? "—" : escapeHtml(storage.db_path || "")),
      row("DB size", formatBytes(storage.db_size_bytes)),
      row("WAL size", formatBytes(storage.wal_size_bytes)),
      row("Scans", String(storage.scan_count || 0)),
      row("Findings", String(storage.finding_count || 0)),
      row("Triage decisions", String(storage.triage_count || 0)),
      row("Oldest", when(storage.oldest_scan_at)),
      row("Newest", when(storage.newest_scan_at)),
      row("Retention", `newest ${storage.retention_limit || 200} scans`),
      row("Stored report payloads", formatBytes(storage.report_bytes_stored)),
      row("ETA calibration", formatBytes(storage.eta_calibration_bytes)),
    ].join("");
  }

  function renderStorageScans() {
    const list = $("#storage-scan-list");
    if (!list) return;
    const scans = (storageScansAll ? storageScansAllData : null) || lastHistoryScans || [];
    const count = storageScansAll ? storageScansAllData.length : (lastStorageCount || scans.length);
    list.innerHTML = scans.length
      ? `<div class="storage-scan-head">Scans (${storageScansAll ? scans.length : count}${storageScansAll ? " · all" : " · newest"})</div>`
        + scans.map((s) => {
          const when = s.created_at ? new Date(s.created_at * 1000).toLocaleString() : "";
          return `<div class="storage-scan-row">` +
            `<span class="history-when">#${s.scan_id}</span>` +
            `<span class="history-target" title="${escapeHtml(s.target || "")}">${escapeHtml(s.target || s.mode || "")}</span>` +
            `<span class="meta">${when} · ${s.findings_total || 0} finding(s)</span>` +
            (s.report_stored
              ? `<button class="btn ghost btn-sm storage-scan-view" data-storage-view="${s.scan_id}" type="button">View</button>`
              : "") +
            `<button class="btn ghost btn-sm storage-scan-delete" data-storage-delete="${s.scan_id}" type="button">Delete</button>` +
            `</div>`;
        }).join("")
      : `<span class="storage-unknown">No scans stored.</span>`;
    list.querySelectorAll(".storage-scan-view").forEach((btn) => {
      btn.addEventListener("click", () => viewHistoryScan(btn.dataset.storageView, btn));
    });
    list.querySelectorAll(".storage-scan-delete").forEach((btn) => {
      btn.addEventListener("click", () => deleteHistoryScan(btn.dataset.storageDelete, btn));
    });
    const toggle = $("#storage-show-all");
    if (toggle) {
      toggle.hidden = !(count > (storageScansAll ? 0 : scans.length));
      toggle.textContent = storageScansAll
        ? "Show recent only"
        : `Show all scans (${count})`;
    }
  }

  async function toggleStorageScanList() {
    const toggle = $("#storage-show-all");
    storageScansAll = !storageScansAll;
    if (storageScansAll) {
      const data = await getJSON("/api/history?limit=200");
      storageScansAllData = Array.from(data.scans || []);
    } else {
      storageScansAllData = null;
    }
    renderStorageScans();
    if (toggle) toggle.disabled = false;
  }

  async function deleteHistoryScan(scanId, btn) {
    if (!scanId) return;
    if (!confirm(`Delete scan #${scanId} and its findings from this machine's history? This cannot be undone.`)) return;
    if (btn) btn.disabled = true;
    try {
      const res = await fetch(apiUrl(`/api/history/${encodeURIComponent(scanId)}`), {
        method: "DELETE",
        headers: authHeaders(),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || body.ok === false) throw new Error(body.error || "Delete failed.");
      setStorageStatus(`${svgIcon("check")} Deleted scan #${scanId}.`);
      await refreshHistory();
      // Keep the storage list in the mode the user chose (all vs recent).
      if (storageScansAll) {
        const full = await getJSON("/api/history?limit=200");
        storageScansAllData = Array.from(full.scans || []);
      }
      await refreshStoragePanel();
    } catch (err) {
      setStorageStatus(err && err.message ? err.message : "Delete failed.");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function deleteAllHistory() {
    if (!confirm(
      "Delete ALL scan history (scans, findings and stored reports) from this machine? "
      + "This cannot be undone. ETA timing stats are kept — they are anonymous, not your content.",
    )) return;
    try {
      const res = await fetch(apiUrl("/api/history"), { method: "DELETE", headers: authHeaders() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || body.ok === false) throw new Error(body.error || "Delete failed.");
      setStorageStatus(`${svgIcon("check")} Deleted ${body.deleted_scans || 0} scan(s) and ${body.deleted_findings || 0} finding(s).`);
      await refreshHistory();
      await refreshStoragePanel();
    } catch (err) {
      setStorageStatus(err && err.message ? err.message : "Delete failed.");
    }
  }

  function clearBrowserData() {
    const tokenBox = $("#storage-clear-token");
    const alsoToken = !!(tokenBox && tokenBox.checked);
    let message = "Clear this browser's stored data? This removes triage statuses (localStorage) and the last report payload (sessionStorage).";
    if (alsoToken) {
      message += " The pairing token will be removed too, and this tab will be logged out until you re-pair.";
    }
    if (!confirm(message)) return;
    try { localStorage.removeItem("scriptsentry-triage"); } catch { /* storage unavailable */ }
    try { sessionStorage.removeItem("scriptsentry_last_result"); } catch { /* storage unavailable */ }
    if (alsoToken) setApiToken("");
    setStorageStatus("✅ Cleared this browser's stored data." + (alsoToken ? " Pairing token removed." : ""));
    renderStorageScans();
  }

  async function downloadHistoryExport() {
    try {
      const res = await fetch(apiUrl("/api/history/export?include=payload"), {
        headers: authHeaders(),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || "Export failed.");
      }
      const blob = await res.blob();
      saveBlob(blob, "scriptsentry-history-export.json");
      setStorageStatus("✅ Download started — scriptsentry-history-export.json");
    } catch (err) {
      setStorageStatus(err && err.message ? err.message : "Export failed.");
    }
  }

  function initStorageControls() {
    const link = $("#history-storage-link");
    if (link) {
      link.addEventListener("click", () => {
        openPrivacyModal();
        setTimeout(() => {
          const section = $("#storage-section");
          if (section) section.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 40);
      });
    }
    const deleteAll = $("#storage-delete-all");
    if (deleteAll) deleteAll.addEventListener("click", deleteAllHistory);
    const clear = $("#storage-clear-browser");
    if (clear) clear.addEventListener("click", clearBrowserData);
    const exportBtn = $("#storage-export");
    if (exportBtn) exportBtn.addEventListener("click", downloadHistoryExport);
    const showAll = $("#storage-show-all");
    if (showAll) showAll.addEventListener("click", () => {
      showAll.disabled = true;
      toggleStorageScanList().finally(() => { showAll.disabled = false; });
    });
    // Always-visible entry point in the results header: the storage panel is
    // deliberately inside the setup dialog (not a sixth view), so
    // discoverability comes from one button that opens it and scrolls there.
    const headerLink = $("#storage-open");
    if (headerLink) {
      headerLink.addEventListener("click", () => {
        openPrivacyModal();
        setTimeout(() => {
          const section = $("#storage-section");
          if (section) section.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 40);
      });
    }
  }

  /* ---------------- Local file upload ---------------- */

  let pendingFiles = [];

  const JS_EXT = /\.(js|mjs|cjs|jsx|ts|map|txt)$/i;

  function updateFileList() {
    const list = $("#file-list");
    if (!list) return;
    setFieldError("#dropzone", "#file-error", "");
    if (!pendingFiles.length) {
      list.innerHTML = "";
      return;
    }
    list.innerHTML = pendingFiles.map((f, i) => `<div class="file-item">
      <span>${svgIcon("file")}</span>
      <span class="fname">${escapeHtml(f.name)}</span>
      <span class="fsize">${formatBytes(f.size)}</span>
      <button class="fremove" data-i="${i}" title="Remove" type="button">${svgIcon("x")}</button>
    </div>`).join("");
    list.querySelectorAll(".fremove").forEach((btn) => {
      btn.addEventListener("click", () => {
        pendingFiles.splice(parseInt(btn.dataset.i, 10), 1);
        updateFileList();
      });
    });
  }

  function addFiles(fileList) {
    const files = Array.from(fileList || []);
    const rejected = [];
    for (const file of files) {
      const okExt = JS_EXT.test(file.name) || /javascript/i.test(file.type);
      if (!okExt) {
        rejected.push(file.name);
        continue;
      }
      if (file.size > 3 * 1024 * 1024) {
        rejected.push(`${file.name} (over 3 MB)`);
        continue;
      }
      // De-dupe by name+size.
      if (!pendingFiles.some((f) => f.name === file.name && f.size === file.size)) {
        pendingFiles.push({ name: file.name, size: file.size, handle: file });
      }
    }
    if (rejected.length) {
      setFieldError("#dropzone", "#file-error",
        "Skipped: " + rejected.slice(0, 4).map(escapeHtml).join(", ") +
        (rejected.length > 4 ? ` (and ${rejected.length - 4} more)` : "") +
        ". Supported: .js / .mjs / .cjs / .jsx / .ts, max 3 MB each.");
    }
    updateFileList();
  }

  function initUpload() {
    const input = $("#file-input");
    const zone = $("#dropzone");
    if (input) {
      input.addEventListener("change", () => addFiles(input.files));
    }
    if (zone) {
      ["dragenter", "dragover"].forEach((ev) =>
        zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.add("dragover"); }));
      ["dragleave", "drop"].forEach((ev) =>
        zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.remove("dragover"); }));
      zone.addEventListener("drop", (e) => {
        if (e.dataTransfer && e.dataTransfer.files) addFiles(e.dataTransfer.files);
      });
    }
    const clearBtn = $("#clear-files");
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        pendingFiles = [];
        if (input) input.value = "";
        setFieldError("#dropzone", "#file-error", "");
        updateFileList();
      });
    }
    const analyzeBtn = $("#analyze-files");
    if (analyzeBtn) analyzeBtn.addEventListener("click", analyzeFiles);
  }

  async function analyzeFiles() {
    setFieldError("#dropzone", "#file-error", "");
    if (!pendingFiles.length) {
      setFieldError("#dropzone", "#file-error", "Choose at least one JavaScript file to analyze.");
      return;
    }
    // Read files locally in the browser BEFORE the connectivity check, so a
    // hosted-page hand-off can carry the exact files in the transfer link
    // (they stay in the browser either way — nothing is uploaded to a cloud).
    const payloadFiles = [];
    for (const f of pendingFiles) {
      if (typeof f.content === "string" && f.content.trim()) {
        payloadFiles.push({ filename: f.name, code: f.content });
        continue;
      }
      if (!f.handle) continue;
      try {
        const text = await f.handle.text();
        if (text && text.trim()) payloadFiles.push({ filename: f.name, code: text });
      } catch {
        setFieldError("#dropzone", "#file-error", `Could not read ${f.name}.`);
        return;
      }
    }
    if (!payloadFiles.length) {
      setFieldError("#dropzone", "#file-error", "Could not read the selected files.");
      return;
    }
    const query = { mode: "code", files: payloadFiles };
    lastQuery = query;
    currentScanRequest = query;
    if (!(await ensureBackend())) return;
    showLoading(`Analyzing ${payloadFiles.length} local file(s)…`);
    try {
      const data = await postJSON("/api/analyze", query);
      lastJobId = data.job_id;
      renderProgress(data.job || { percent: 0, message: "Starting…" });
      await pollJob(data.job_id);
      await finishJob(data.job_id);
    } catch (err) {
      await handleAnalysisError(err, { urlMode: false });
    } finally {
      hideLoading();
    }
  }

  /* ---------------- Report export ---------------- */

  async function exportReport(format) {
    if (!lastQuery) {
      setEngineStatus("checking", "Run an analysis first, then export a report.");
      $("#results").scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
    if (!(await ensureBackend())) return;
    showLoading("Generating report…");
    try {
      const query = lastJobId ? { ...lastQuery, job_id: lastJobId } : lastQuery;
      const res = await fetch(apiUrl(`/api/report?format=${format}`), {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify(query),
      });
      if (!res.ok) {
        // The engine answers errors as JSON ({ok:false, error}); surface the
        // real reason ("Analysis is still running…", unknown job, failed
        // scan) instead of a generic failure.
        let message = "";
        try {
          const body = await res.json();
          message = (body && body.error) || "";
        } catch {
          const text = await res.text().catch(() => "");
          message = text ? text.slice(0, 240) : "";
        }
        const err = new Error(message || "Report generation failed.");
        err.statusCode = res.status;
        throw err;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = {
        txt: "scriptsentry-report.txt",
        html: "scriptsentry-report.html",
        csv: "scriptsentry-report.csv",
        sarif: "scriptsentry-report.sarif",
      }[format] || "scriptsentry-report.txt";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (err) {
      setEngineStatus("checking", err.message || "Report generation failed.");
      // Only a connection/pairing problem should open the setup dialog. An
      // engine *rejection* (still running, failed scan, unknown job) is an
      // analysis-state issue — it is shown in the status pill, not as a
      // "pair your engine" wizard.
      if (isConnectionFailure(err)) {
        showConnectionError(err);
        openPrivacyModal();
      }
    } finally {
      hideLoading();
    }
  }

  /* ---------------- Rendering ---------------- */

  function renderEngineNotes() {
    const node = $("#engine-notes");
    if (!node || !payload) return;
    const notes = [];
    const meta = payload.meta || {};
    const parser = meta.ast_parser || {};
    // An empty URL scan used to look identical to a successful one. Say why
    // nothing was analyzed instead of showing an empty dashboard.
    const summary = payload.summary || {};
    if (meta.analysis_mode === "url" && Number(summary.total_files || 0) === 0) {
      const scanSummary = meta.scan_summary || {};
      const page = scanSummary.page || {};
      if (page.page_fetch === "failed") {
        notes.push(
          "<b>Nothing was analyzed — the page could not be downloaded.</b> The site may be unreachable, "
          + "blocked the engine's request (bot protection), or the URL may be wrong. Check the address "
          + "and your connection, then scan again.",
        );
      } else {
        notes.push(
          "<b>No JavaScript was discovered on this page.</b> The page may genuinely have none, or its "
          + "scripts may be injected at runtime by a loader. The optional runtime pass (headless browser) "
          + "can catch scripts that only appear after execution.",
        );
      }
    }
    if (parser.available === false) {
      // Say what it *costs*, not just that something is missing: in fallback
      // mode confidence is capped and some flows are never found, so results
      // here are a floor rather than a complete picture.
      notes.push(
        `<b>Reduced-depth analysis — results are incomplete.</b> The JavaScript parser `
        + `(<code>${escapeHtml(parser.name || "esprima")}</code>) is not installed, so this scan used `
        + "line-based matching instead of full AST taint tracking. Source-to-sink flows are capped at "
        + "<b>medium</b> confidence and some are missed entirely. Treat this as a lower bound, then install "
        + `it and re-scan: <code>${escapeHtml(parser.install_hint || "pip install esprima")}</code>.`,
      );
    }
    const mappedFiles = (payload.files || []).filter((f) => Number(f.source_map?.analyzed_sources || 0) > 0);
    if (mappedFiles.length) {
      const totalSources = mappedFiles.reduce((n, f) => n + Number(f.source_map.analyzed_sources || 0), 0);
      const mapFindings = mappedFiles.reduce((n, f) => n + Number(f.source_map.sources_findings || 0), 0);
      notes.push(
        `<b>${svgIcon("link")} Source maps analyzed.</b> ${totalSources} original source file(s) across ${mappedFiles.length} bundle(s) `
        + `were recovered from source maps and analyzed; ${mapFindings} finding(s) are attributed to their `
        + "original pre-build file names (marked with the link icon in the Findings view).",
      );
    }
    const warnings = new Set();
    (payload.files || []).forEach((f) => (f.analysis_warnings || []).forEach((w) => warnings.add(w)));
    warnings.forEach((w) => notes.push(escapeHtml(w)));
    node.innerHTML = notes.length
      ? notes.map((n) => `<div class="engine-note">ℹ️ ${n}</div>`).join("")
      : "";
    node.hidden = !notes.length;
  }

  /* Keep the last result for the lifetime of this tab: a reload or an
   * accidental navigation should not cost you another scan. */
  const STORE_KEY = "scriptsentry_last_result";
  const STORE_LIMIT = 2 * 1024 * 1024;  // sessionStorage is typically ~5 MB

  function persistPayload() {
    try {
      const text = JSON.stringify(payload);
      if (!text || text.length > STORE_LIMIT) return;
      sessionStorage.setItem(STORE_KEY, text);
    } catch {
      /* storage unavailable or full -- a re-scan is always possible */
    }
  }

  function restorePayload() {
    try {
      const text = sessionStorage.getItem(STORE_KEY);
      if (!text) return false;
      const parsed = JSON.parse(text);
      if (!parsed || !parsed.summary) return false;
      payload = parsed;
      return true;
    } catch {
      return false;
    }
  }

  function renderDashboard() {
    if (!payload) return;
    const results = $("#results");
    results.classList.add("show");
    renderEngineNotes();
    // Tell the visitor what kind of run this was — "Uploaded files" is a
    // friendlier label than a generic "Source snippet" for a multi-file scan.
    const metaSource = String(payload.meta.source || "");
    const modeLabel = payload.meta.analysis_mode === "url"
      ? "Remote URL"
      : /file\(s\)$/.test(metaSource) ? "Uploaded files" : "Source snippet";
    $("#result-meta").textContent = `${payload.meta.engine} · ${modeLabel} · ${payload.meta.generated_at || ""}`;
    renderSummary();
    renderExecutiveSummary();
    renderPriorities();
    renderRiskBreakdown();
    renderSignals();
    renderScripts();
    renderDeps();
    renderCharts();
    renderTimeline();
    renderAttack();
    renderFlows();
    renderSecrets();
    renderUnifiedFindings();
    renderRuntime();
    renderScanSummary();
    renderFiles();
    persistPayload();
  }

  const SEV_COLOR = { CRITICAL: "#ff4d6d", HIGH: "#ff9f43", MEDIUM: "#ffd166", LOW: "#22d3ee", INFO: "#a78bfa" };
  const CONF_LABEL = { confirmed: "confirmed", high: "high", medium: "medium", low: "low" };

  /* Overview, plain language: what a non-technical reader needs to know.
     The same evidence as the technical sections, said in sentences —
     verdict, counts, one block per distinct finding kind, honest notes. */
  function renderExecutiveSummary() {
    const card = $("#exec-card");
    if (!card) return;
    const es = payload.executive_summary;
    if (!es) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    const verdict = $("#exec-verdict");
    const counts = $("#exec-counts");
    const list = $("#exec-findings");
    const notes = $("#exec-notes");
    if (verdict) verdict.textContent = es.verdict || "";
    if (counts) counts.textContent = es.counts_in_words || "";
    if (notes) notes.textContent = (es.notes || []).join(" ");
    if (!list) return;
    const items = es.findings_in_plain_terms || [];
    if (!items.length) {
      list.innerHTML = `<li><span class="risk-dot" style="color:#34d399"></span><span>No findings need explanation — nothing actionable was detected.</span></li>`;
      return;
    }
    list.innerHTML = items.map((item) => {
      const color = SEV_COLOR[item.severity] || "#22d3ee";
      const where = item.where ? ` <i>(${escapeHtml(item.where)})</i>` : "";
      return `<li><span class="risk-dot" style="color:${color}"></span>` +
        `<span><b>${escapeHtml(item.title)}</b>${where}<br/>` +
        `<span class="meta">${escapeHtml(item.meaning)}</span><br/>` +
        `<span><b>What to do:</b> ${escapeHtml(item.action)}</span></span></li>`;
    }).join("");
  }

  /* Overview: answer "is it risky / why / what first" immediately. */
  function renderPriorities() {
    const priorities = (payload.summary.priorities || []).filter(Boolean);
    const panel = $("#priority-list");
    if (!panel) return;
    if (!priorities.length) {
      panel.innerHTML = `<li><span class="risk-dot" style="color:#34d399"></span><span><b>No actionable findings.</b> Only routine observations — this application looks low-risk from the analyzed code.</span></li>`;
      return;
    }
    panel.innerHTML = priorities.slice(0, 6).map((p, i) => {
      const color = SEV_COLOR[p.severity] || "#22d3ee";
      const where = p.location ? ` · ${escapeHtml(p.location)}` : "";
      const detail = p.source ? `${escapeHtml(p.source)} → ${escapeHtml(p.sink || "")}` : escapeHtml(p.sink || "");
      const limits = (p.limitations || []).length
        ? `<br><span style="color:#fbbf24;font-size:11px">${svgIcon("alert")} ${escapeHtml(p.limitations[0])}</span>` : "";
      return `<li style="animation-delay:${i * 0.05}s">
        <span class="risk-dot" style="color:${color}"></span>
        <span><b>${escapeHtml(p.type)}</b> · ${escapeHtml(p.severity)} · confidence ${escapeHtml(CONF_LABEL[p.confidence] || p.confidence || "?")}${where}
        <br><span style="color:#8ea2c1">${detail}</span>${limits}</span>
      </li>`;
    }).join("");
  }

  function renderRiskBreakdown() {
    const contributors = payload.summary.risk_contributors || [];
    const panel = $("#risk-breakdown");
    if (!panel) return;
    if (!contributors.length) {
      panel.innerHTML = `<div class="modal-note">No risk contributors — score 0.</div>`;
      return;
    }
    const maxPoints = Math.max(...contributors.map((c) => c.points), 1);
    panel.innerHTML = contributors.map((c) => {
      const width = Math.max(4, Math.min(100, (c.points / maxPoints) * 100));
      const color = c.tier >= 3 ? "#ff4d6d" : c.tier === 2 ? "#ff9f43" : c.tier === 1 ? "#ffd166" : "#22d3ee";
      return `<div class="category">
        <div class="name"><span>+${c.points} · ${escapeHtml(c.label)}</span><b style="color:${color}">${c.points}</b></div>
        <div class="cat-bar" aria-hidden="true"><i style="--cat:${color};width:${width}%"></i></div>
      </div>`;
    }).join("");
  }

  // The engine is not consistent about the shape of a finding's `evidence`:
  // coarse risk signals carry an array of strings, while source-to-sink
  // findings carry a single string. Normalise before joining so a string never
  // reaches `.join()` (which would throw and abort the whole dashboard render).
  function evidenceList(evidence) {
    if (Array.isArray(evidence)) return evidence.map((x) => String(x == null ? "" : x));
    if (evidence == null) return [];
    if (typeof evidence === "string") return evidence.trim() ? [evidence] : [];
    return [String(evidence)];
  }

  function jsEvidence(f) {
    return window.ScriptSentryEvidence?.disclosure({ ...f, triage_status: getStatus(f) }, {
      kind: "js", generated_at: payload?.meta?.generated_at,
    }) || "";
  }

  function renderSignals() {
    // Observations = interesting behavior that is not a proven vulnerability:
    // coarse risk signals plus informational/sanitized findings. This keeps
    // the Findings view honest about what is (and isn't) actionable.
    const signals = payload.summary.signals || [];
    const findings = payload.summary.findings || [];
    const observationFindings = findings.filter((f) => isObservation(f));
    const sevColor = SEV_COLOR;

    const signalHtml = signals.slice(0, 14).map((s, i) => {
      const isFlow = s.status === "open" || s.confidence === "high" || s.confidence === "confirmed";
      const color = sevColor[s.severity] || "#22d3ee";
      return `<li style="animation-delay:${i * 0.04}s">
        <span class="risk-dot" style="color:${isFlow ? "#fb7185" : color}"></span>
        <div class="finding-content"><b>${escapeHtml(s.title || s.id)}</b> · ${escapeHtml(s.file || "")}<br>
        <span style="color:#8ea2c1">${escapeHtml(evidenceList(s.evidence).slice(0, 2).join(" · "))}</span>
        <span class="quality-chip">${escapeHtml(s.confidence || "low")} confidence</span>${jsEvidence(s)}</div>
      </li>`;
    });

    const findingHtml = observationFindings.slice(0, 10).map((f, i) => {
      const color = sevColor[f.severity] || "#22d3ee";
      return `<li style="animation-delay:${(signalHtml.length + i) * 0.04}s">
        <span class="risk-dot" style="color:${color}"></span>
        <div class="finding-content"><b>${escapeHtml(f.type || f.id)}</b> · ${escapeHtml(f.file || "")}<br>
        <span style="color:#8ea2c1">${escapeHtml(f.sink || (Array.isArray(f.evidence) ? f.evidence.join(" ") : f.evidence) || "")}</span>${jsEvidence(f)}</div>
      </li>`;
    });

    const rows = signalHtml.concat(findingHtml);
    if (signals.length > 14 || observationFindings.length > 10) rows.push(`<li class="truncation-note">Showing up to 14 signals and 10 observation findings. The report export contains the supplied observation payload.</li>`);
    $("#risk-signals").innerHTML = rows.length
      ? rows.join("")
      : `<li><span class="risk-dot" style="color:#34d399"></span><span>No security observations raised. This scan found only routine code patterns.</span></li>`;
  }

  function renderScripts() {
    const scripts = payload.script_inventory || [];
    const panel = $("#script-panel");
    if (!panel) return;
    if (!scripts.length) {
      panel.innerHTML = `<div class="finding-chip"><span class="chip-title">No script inventory available for this analysis.</span></div>`;
      return;
    }

    const partyColor = { first_party: "#34d399", third_party: "#fb7185", inline: "#22d3ee", file: "#f97316", unknown: "#a78bfa" };
    const sorted = scripts.slice().sort((a, b) => ((b.risk || {}).score || 0) - ((a.risk || {}).score || 0));

    panel.innerHTML = sorted
      .map((s, i) => {
        const caps = s.capabilities || {};
        const risk = s.risk || {};
        const reads = caps.reads || [];
        const writes = caps.writes || [];
        const external = caps.external_destinations || [];
        const domains = Array.from(new Set(external.map((d) => d.domain).filter(Boolean))).slice(0, 6);
        const apis = (s.browser_apis || []).filter((a) => a.enabled);
        const runtimeRequests = s.runtime_requests || [];
        const loadedBy = s.loaded_by || [];
        const pagesPresent = s.pages_present || [];
        return `<div class="finding-chip" style="animation-delay:${i * 0.05}s">
          <span class="chip-title" style="color:${partyColor[s.party] || "#22d3ee"}">
            ${escapeHtml(s.name)} · ${escapeHtml(s.party || "unknown")} · risk ${risk.score || 0}/100
          </span>
          <div style="color:#8ea2c1">${escapeHtml(s.load_method || "unknown")} · ${escapeHtml(s.domain || "inline")} · ${s.finding_count || 0} findings</div>
          ${loadedBy.length ? `<div><b>Loaded by:</b> ${loadedBy.slice(0, 4).map(escapeHtml).join(" · ")}</div>` : ""}
          ${pagesPresent.length ? `<div><b>Present on:</b> ${pagesPresent.slice(0, 4).map(escapeHtml).join(" · ")}</div>` : ""}
          ${risk.factors && risk.factors.length ? `<div><b>Why:</b> ${risk.factors.slice(0, 4).map(escapeHtml).join(" · ")}</div>` : ""}
          ${reads.length ? `<div><b>Reads:</b> ${reads.map(escapeHtml).join(", ")}</div>` : ""}
          ${writes.length ? `<div><b>Writes:</b> ${writes.map(escapeHtml).join(", ")}</div>` : ""}
          ${domains.length ? `<div><b>External destinations:</b> ${domains.map(escapeHtml).join(", ")}</div>` : ""}
          ${apis.length ? `<div><b>Browser APIs:</b> ${apis.map((a) => `${a.label} ${a.enabled ? "✓" : "✗"}`).join(" · ")}</div>` : ""}
          ${runtimeRequests.length ? `<div><b>Runtime network initiated:</b> ${runtimeRequests.slice(0, 6).map((r) => `${r.method || "GET"} ${r.url || ""}`).map(escapeHtml).join(" · ")}</div>` : ""}
        </div>`;
      })
      .join("");
  }

  function renderDeps() {
    const summary = payload.summary;
    const items = [
      ["Dependencies", summary.dependencies || [], "#a78bfa"],
      ["Transport", summary.transport || [], "#38bdf8"],
      ["HTTP Methods", summary.methods || [], "#fb7185"],
    ];
    $("#dep-panel").innerHTML = items
      .filter(([, v]) => v && v.length)
      .map(([name, vals, color]) => `<div class="finding-chip"><span class="chip-title" style="color:${color}">${escapeHtml(name)} · ${vals.length}</span>${vals.map((v) => `<div>• ${escapeHtml(v)}</div>`).join("")}</div>`)
      .join(`<div class="finding-chip"><span class="chip-title">No external dependencies mapped</span></div>`);
  }

  /* ---------------- Dedicated view rendering ---------------- */

  function runtimeItemText(item) {
    if (typeof item === "string") return item;
    if (!item) return "";
    if (item.method && item.url) return `${item.method} ${item.url}${item.status ? ` [${item.status}]` : ""}${item.initiated_by?.length ? ` · initiated by ${item.initiated_by.slice(0, 2).join(", ")}` : ""}`;
    if (item.sink) return `${item.sink}: ${item.value || ""}`;
    if (item.kind) return item.code ? `${item.kind}: ${item.code}` : item.kind;
    if (item.storage) return item.key ? `${item.storage} ${item.operation || "setItem"} → ${item.key} (${item.valueLength || ""} chars)` : item.storage;
    return item.code || item.value || item.key || item.url || item.text || item.name || "";
  }

  function renderRuntime() {
    const evidence = payload.runtime_evidence || {};
    const findings = payload.runtime_findings || [];
    const panel = $("#runtime-panel");
    if (!panel) return;

    if (!evidence.status) {
      const why = (payload.meta || {}).analysis_mode === "url"
        ? "No runtime pass ran for this URL scan."
        : "Code & file scans are static — runtime evidence needs a live URL.";
      panel.innerHTML = `<div class="finding-chip"><span class="chip-title">${why}</span></div>`;
      return;
    }

    const statusText = {
      captured: "Captured locally",
      missing_dependency: "Playwright not installed",
      disabled: "Disabled",
      browser_failed: "Browser failed",
      error: "Capture failed",
    }[evidence.status] || evidence.status;
    const statusColor = evidence.captured ? "#34d399" : "#fbbf24";
    const detail = (arr) => (arr || []).map(runtimeItemText).filter(Boolean);

    const metrics = [
      ["Status", statusText, statusColor],
      ["Duration", `${evidence.duration_ms || 0} ms`, "#22d3ee"],
      ["Requests", (evidence.requests || []).length, "#38bdf8"],
      ["Console", (evidence.console || []).length, "#a78bfa"],
      ["DOM Sinks", (evidence.dom_sinks || []).length, "#fb7185"],
      ["Eval / Timers", (evidence.eval_calls || []).length + (evidence.string_timers || []).length, "#f97316"],
      ["WebSockets", (evidence.websockets || []).length, "#f472b6"],
      ["Storage Keys", new Set([...(evidence.local_storage_keys || []), ...(evidence.session_storage_keys || []), ...(evidence.cookie_names || [])]).size, "#8b5cf6"],
      ["Messages", (evidence.post_messages || []).length + (evidence.message_listeners || []).length, "#c084fc"],
    ];

    const panels = [
      ["Network Requests", detail(evidence.requests).slice(0, 28), "#38bdf8"],
      ["Console", detail(evidence.console).slice(0, 28), "#a78bfa"],
      ["Page / Request Errors", detail([...(evidence.page_errors || []).map((x) => ({ text: x })), ...(evidence.failed_requests || [])]).slice(0, 20), "#fb7185"],
      ["WebSockets", detail(evidence.websockets).slice(0, 20), "#f472b6"],
      ["Eval & String Timers", detail([...(evidence.eval_calls || []), ...(evidence.string_timers || [])]).slice(0, 20), "#f97316"],
      ["DOM Sinks", detail(evidence.dom_sinks).slice(0, 20), "#fb7185"],
      ["Storage & Cookies", detail(evidence.storage_writes).concat(detail(evidence.storage_reads)).concat((evidence.cookie_names || []).map((n) => `cookie: ${n}`)).concat((evidence.local_storage_keys || []).map((n) => `localStorage key: ${n}`)).concat((evidence.session_storage_keys || []).map((n) => `sessionStorage key: ${n}`)).slice(0, 30), "#8b5cf6"],
      ["Messages", detail([...(evidence.post_messages || []), ...(evidence.message_listeners || [])]).slice(0, 20), "#c084fc"],
      ["Dynamic Scripts / Frames", detail([...(evidence.scripts || []), ...(evidence.frames || [])]).slice(0, 30), "#60a5fa"],
      ["Runtime Findings", findings.map((f) => `${f.severity || "MEDIUM"} · ${f.type || f.id} · ${evidenceList(f.evidence).join(" · ")}`).slice(0, 20), "#ff4d6d"],
    ].filter(([, v]) => v && v.length);

    panel.innerHTML = `
      <p class="evidence-footnote">Runtime capture covers one bounded visit, not every application state or role. Lists below are capped display summaries; use the JSON export for supplied events. Captured activity is not automatically exploit confirmation.</p>
      <div class="finding-grid" style="margin-bottom:14px">
        ${metrics.map(([n, v, color]) => `<div class="finding-chip"><span class="chip-title" style="color:${color}">${escapeHtml(n)}</span><div>${escapeHtml(v)}</div></div>`).join("")}
      </div>
      ${!evidence.captured ? `<div class="finding-chip" style="margin-bottom:14px"><span class="chip-title" style="color:#fbbf24">${escapeHtml(statusText)}</span><div>${escapeHtml(evidence.reason || evidence.status)}</div></div>` : ""}
      <div class="finding-grid">
        ${panels.map(([name, vals, color]) => `<div class="finding-chip"><span class="chip-title" style="color:${color}">${escapeHtml(name)} · ${vals.length}</span>${vals.map((v) => `<div>• ${escapeHtml(v)}</div>`).join("")}</div>`).join("") || `<div class="finding-chip"><span class="chip-title">No notable runtime activity observed.</span></div>`}
      </div>
    `;
  }

  function aggregateAttackSurface() {
    const byKey = {};
    (payload.files || []).forEach((f) => {
      const as = f.attack_surface || {};
      (as.endpoints || []).forEach((e) => {
        const k = `${e.method || "GET"} ${e.url || ""}`;
        byKey[k] = byKey[k] || { method: e.method || "GET", url: e.url || "", params: e.params || {}, headers: e.headers || {}, body_fields: e.body_fields || [], auth: e.auth || "", internal: !!e.internal, count: 0 };
        byKey[k].count++;
      });
      (as.websockets || []).forEach((e) => {
        const k = `WS ${e.url || ""}`;
        byKey[k] = byKey[k] || { method: "WS", url: e.url || "", protocols: e.protocols || [], count: 0 };
        byKey[k].count++;
      });
      (as.sse || []).forEach((e) => {
        const k = `SSE ${e.url || ""}`;
        byKey[k] = byKey[k] || { method: "SSE", url: e.url || "", count: 0 };
        byKey[k].count++;
      });
    });
    return Object.values(byKey);
  }

  function renderAttack() {
    const endpoints = aggregateAttackSurface();
    const graphql = (payload.files || []).flatMap((f) => (f.attack_surface || {}).graphql?.operations || []);
    const params = [];
    const headers = [];
    const body = [];
    const auth = [];
    const internal = [];
    const hashRoutes = [];
    (payload.files || []).forEach((f) => {
      const as = f.attack_surface || {};
      params.push(...(as.parameters || []));
      headers.push(...(as.headers || []));
      body.push(...(as.body_fields || []));
      auth.push(...(as.auth_hints || []));
      internal.push(...(as.internal_endpoints || []));
      hashRoutes.push(...(as.hash_routes || []));
    });

    const panels = [
      ["Endpoints & Realtime", endpoints, (e) => `${e.method} ${e.url}${e.internal ? " ⚠internal" : ""}`, "#22d3ee"],
      ["GraphQL Operations", graphql, (g) => `${g.operation}${g.line ? ` (L${g.line})` : ""}`, "#a78bfa"],
      ["SPA Hash Routes", hashRoutes, (r) => `#${r.route || ""}${r.internal ? " ⚠internal" : ""}`, "#ffd166"],
      ["Parameters", params, (p) => p, "#38bdf8"],
      ["Headers", headers, (h) => h, "#fb7185"],
      ["Body Fields", body, (b) => b, "#34d399"],
      ["Auth Hints", auth, (a) => a.type || a.url || "", "#fbbf24"],
      ["Internal / Hidden", internal, (e) => e.url || e.method || "", "#ff4d6d"],
    ];
    $("#attack-panel").innerHTML = panels
      .filter(([, v]) => Array.isArray(v) && v.length)
      .map(([name, vals, fmt, color]) => {
        const unique = Array.from(new Set(vals.map(fmt))).filter(Boolean).slice(0, 30);
        return `<div class="finding-chip"><span class="chip-title" style="color:${color}">${escapeHtml(name)} · ${unique.length}</span>${unique.map((v) => `<div>• ${escapeHtml(v)}</div>`).join("")}</div>`;
      })
      .join(`<div class="finding-chip"><span class="chip-title">No endpoints mapped</span></div>`);
  }

  function renderFlows() {
    const flows = (payload.files || []).flatMap((f) => (f.dataflows || []).map((flow) => ({ ...flow, file: f.name })));
    $("#flow-panel").innerHTML = flows.length
      ? flows.slice(0, 40).map((flow, i) => {
          const sev = flow.severity || "MEDIUM";
          const color = SEV_COLOR[sev] || "#22d3ee";
          const path = (flow.flow || []).slice(0, 8).join(" → ");
          const quality = flow.analysis_quality ? `<span class="quality-chip quality-${flow.analysis_quality}">${escapeHtml(flow.analysis_quality)} quality</span>` : "";
          const limits = (flow.limitations || []).slice(0, 2).map((l) => `<br><span style="color:#fbbf24;font-size:11px">${svgIcon("alert")} ${escapeHtml(l)}</span>`).join("");
          return `<li style="animation-delay:${i * 0.04}s">
            <span class="risk-dot" style="color:${color}"></span>
            <div class="finding-content"><b>${escapeHtml(flow.type || "Source→sink flow")}</b> · ${escapeHtml(STATUS_LABEL[getStatus(flow)] || flow.status || "open")} · conf ${escapeHtml(CONF_LABEL[flow.confidence] || flow.confidence || "?")} · ${escapeHtml(flow.file || "")} ${flow.line ? `· L${flow.line}` : ""}
            ${quality}
            <br><span style="color:#8ea2c1">source: ${escapeHtml(flow.source || "unknown")} → sink: ${escapeHtml(flow.sink || "")}</span>
            ${path ? `<br><span style="color:#c084fc">path: ${escapeHtml(path)}</span>` : ""}
            ${limits}${jsEvidence(flow)}</div>
          </li>`;
        }).join("")
      : `<li><span class="risk-dot" style="color:#22d3ee"></span><span>No source-to-sink flows detected.</span></li>`;
  }

  function renderSecrets() {
    const secrets = (payload.files || []).flatMap((f) => (f.secrets || []).map((s) => ({ s, f: f.name })));
    const keys = (payload.files || []).flatMap((f) => (f.keys || []).map((s) => ({ s, f: f.name })));
    const ivs = (payload.files || []).flatMap((f) => (f.ivs || []).map((s) => ({ s, f: f.name })));
    const configs = (payload.files || []).flatMap((f) => (f.configs || []).map((s) => ({ s, f: f.name })));
    const panels = [
      ["Secrets", secrets, (x) => `${x.s} (${x.f})`, "#ff4d6d"],
      ["Crypto Keys", keys, (x) => `${x.s} (${x.f})`, "#ff9f43"],
      ["IV / Nonce", ivs, (x) => `${x.s} (${x.f})`, "#ffd166"],
      ["Hardcoded Config", configs, (x) => `${x.s}`, "#fbbf24"],
    ];
    $("#secrets-panel").innerHTML = panels
      .filter(([, v]) => v && v.length)
      .map(([name, vals, fmt, color]) => `<div class="finding-chip"><span class="chip-title" style="color:${color}">${escapeHtml(name)} · ${vals.length}</span>${vals.slice(0, 30).map((x) => `<div>• ${escapeHtml(fmt(x))}</div>`).join("")}</div>`)
      .join(`<div class="finding-chip"><span class="chip-title">No sensitive data surfaced</span></div>`);
  }

  const STATUS_CYCLE = ["open", "needs_review", "confirmed", "false_positive", "informational"];
  const STATUS_LABEL = {
    open: "Open",
    needs_review: "Needs review",
    confirmed: "Confirmed",
    false_positive: "False positive",
    informational: "Informational",
    potential: "Needs review",
  };
  const OBSERVATION_STATUSES = new Set(["informational", "false_positive"]);

  // The status the *engine* reported, before any local triage override.
  // Normalised so "potential" (legacy) maps onto the current vocabulary.
  function getStatusRaw(f) {
    const raw = String((f && f.status) || "").trim().toLowerCase();
    if (!raw) return "";
    return raw === "potential" ? "needs_review" : raw;
  }

  function isObservation(f) {
    if (f.observation) return true;
    if (f.sanitization_detected) return true;
    if (OBSERVATION_STATUSES.has(getStatusRaw(f))) return true;
    return false;
  }



  function findingKey(f) {
    return `${f.id || f.type || "finding"}|${f.file || ""}|${f.line || 0}|${String(f.sink || "").slice(0, 80)}`;
  }

  /* Triage decisions live SERVER-SIDE (core.triage), keyed by the engine's
     line-independent fingerprint: a decision follows a finding across scans
     and line edits, into exports, and off this browser. The old
     localStorage map (line-dependent keys, browser-only) is read only as a
     fallback and migrated to the server on sight. */
  function readLegacyTriage() {
    try { return JSON.parse(localStorage.getItem("scriptsentry-triage") || "{}"); }
    catch { return {}; }
  }

  function getStatus(f) {
    if (f.triage_status) return f.triage_status;
    const legacy = readLegacyTriage()[findingKey(f)];
    if (legacy) return legacy;
    return f.status || "needs_review";
  }

  function setStatus(f) {
    const cur = STATUS_CYCLE.indexOf(getStatus(f));
    const next = STATUS_CYCLE[(cur + 1) % STATUS_CYCLE.length];
    const previous = f.triage_status || null;
    const isDemo = !!(payload && payload.meta && payload.meta.demo);

    if (!f.triage_fp || isDemo) {
      // No engine fingerprint to address (demo report / offline hosted page):
      // keep the old local-only behaviour so the button still works.
      const map = readLegacyTriage();
      map[findingKey(f)] = next;
      localStorage.setItem("scriptsentry-triage", JSON.stringify(map));
      renderUnifiedFindings();
      return;
    }

    // Optimistic update, then persist server-side; revert with a note if the
    // engine refuses (offline, disabled history, invalid status).
    f.triage_status = next;
    renderUnifiedFindings();
    postJSON("/api/triage", { fingerprint: f.triage_fp, status: next })
      .then(() => {})
      .catch(() => {
        if (previous === null) delete f.triage_status; else f.triage_status = previous;
        renderUnifiedFindings();
        showTransferNote("The triage decision could not be saved to the engine.", true);
      });
  }

  /* One-time migration: findings that have a legacy localStorage decision but
     no server decision get pushed to the engine, then the legacy entry is
     dropped. Runs on every render, but only acts on unmigrated leftovers. */
  function migrateLegacyTriage(findings) {
    const legacy = readLegacyTriage();
    const keys = Object.keys(legacy);
    if (!keys.length || !findings.length) return;
    const isDemo = !!(payload && payload.meta && payload.meta.demo);
    if (isDemo) return;
    let migrated = false;
    for (const f of findings) {
      if (!f.triage_fp || f.triage_status) continue;
      const hit = legacy[findingKey(f)];
      if (!hit) continue;
      postJSON("/api/triage", { fingerprint: f.triage_fp, status: hit })
        .then(() => {
          delete legacy[findingKey(f)];
          localStorage.setItem("scriptsentry-triage", JSON.stringify(legacy));
          f.triage_status = hit;
          renderUnifiedFindings();
        })
        .catch(() => {});
      migrated = true;
    }
    if (migrated) renderUnifiedFindings();
  }

  function renderUnifiedFindings() {
    const all = (payload.summary.findings || []).concat(payload.summary.dataflows || []).map((f) => ({ ...f, file: f.file || payload.meta.source }));
    const unique = new Map();
    all.forEach((f) => unique.set(findingKey(f), f));
    // Migrate any legacy browser-only triage decisions to the engine before
    // rendering, so this render already shows the persisted state.
    migrateLegacyTriage(Array.from(unique.values()));
    // Actionable findings only; pure observations are shown separately under
    // "Security Observations".
    const findings = Array.from(unique.values()).filter((f) => {
      const st = getStatus(f);
      return !(OBSERVATION_STATUSES.has(st) || (f.observation && st !== "open" && st !== "confirmed" && st !== "false_positive"));
    });
    // Severity counts drive the filter chips so you can see the shape of the
    // scan before clicking anything.
    const sevCounts = {};
    findings.forEach((f) => {
      const sev = String(f.severity || "MEDIUM").toUpperCase();
      sevCounts[sev] = (sevCounts[sev] || 0) + 1;
    });
    const sevButtons = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
      .filter((sev) => sevCounts[sev])
      .map((sev) => `<button class="file-tab" data-sev="${sev}" title="Filter by ${sev} severity">`
        + `${sev} <b>${sevCounts[sev]}</b></button>`)
      .join("");

    $("#finding-filters").innerHTML = [
      `<input id="finding-search" class="finding-search" type="search" placeholder="Filter by type, file, source or sink…"
              value="${escapeHtml(window.__findingSearch || "")}" aria-label="Search findings" />`,
      ["all", "All"],
      ["open", "Open"],
      ["needs_review", "Needs review"],
      ["confirmed", "Confirmed"],
      ["false_positive", "False positive"],
      ["informational", "Info"],
    ].map((entry) => (typeof entry === "string"
      ? entry
      : `<button class="file-tab ${entry[0] === "all" ? "active" : ""}" data-f="${entry[0]}">${entry[1]}</button>`)).join("")
      + sevButtons;

    const filter = (window.__findingFilter || "all");
    const severity = window.__findingSeverity || "";
    const term = String(window.__findingSearch || "").trim().toLowerCase();
    const matches = (f) => {
      if (filter !== "all" && getStatus(f) !== filter) return false;
      if (severity && String(f.severity || "").toUpperCase() !== severity) return false;
      if (!term) return true;
      return [f.type, f.id, f.file, f.source, f.sink, f.evidence]
        .map((v) => String(Array.isArray(v) ? v.join(" ") : (v == null ? "" : v)).toLowerCase())
        .join(" ").includes(term);
    };
    const list = findings.filter(matches);

    $("#unified-findings").innerHTML = list.length
      ? list.slice(0, 80).map((f, i) => {
          const sev = f.severity || "MEDIUM";
          const color = SEV_COLOR[sev] || "#22d3ee";
          const st = getStatus(f);
          const quality = f.analysis_quality ? `<span class="quality-chip quality-${f.analysis_quality}">${escapeHtml(f.analysis_quality)} quality</span>` : "";
          const limits = (f.limitations || []).length
            ? `<br><span style="color:#fbbf24;font-size:11px">${svgIcon("alert")} Analysis limit: ${escapeHtml(f.limitations[0])}</span>` : "";
          const viaMap = f.via === "source_map"
            ? ` <span title="Found by analyzing the original source code embedded in the bundle's source map" style="color:#60a5fa;font-size:11px">${svgIcon("link")} source map</span>` : "";
          const evidence = window.ScriptSentryEvidence?.disclosure({ ...f, triage_status: getStatus(f) }, { kind: "js", generated_at: payload?.meta?.generated_at }) || "";
          return `<li style="animation-delay:${i * 0.03}s">
            <span class="risk-dot" style="color:${color}"></span>
            <div class="finding-content"><b>${escapeHtml(f.type || f.id || "finding")}</b> · ${escapeHtml(f.severity || "")} · conf ${escapeHtml(CONF_LABEL[f.confidence] || f.confidence || "?")} · ${escapeHtml(f.file || "")}${f.line ? ` · L${f.line}` : ""}${viaMap}<br>
            <span style="color:#8ea2c1">${escapeHtml(f.source ? `${f.source} → ` : "")}${escapeHtml(f.sink || (Array.isArray(f.evidence) ? f.evidence.join(" ") : f.evidence) || "")}</span>
            ${quality}${limits}
            <button class="status-chip status-${st}" data-key="${encodeURIComponent(findingKey(f))}" title="Click to cycle triage status">${escapeHtml(STATUS_LABEL[st] || st)}</button>${evidence}</div>
          </li>`;
        }).join("") + (list.length > 80
          ? `<li class="truncation-note">Showing the first <b>80</b> of <b>${list.length}</b> matching findings — narrow the filters to see the rest.</li>`
          : "")
      : `<li><span class="risk-dot" style="color:#34d399"></span><span>No actionable findings for this filter. See <b>Security Observations</b> for capability signals.</span></li>`;

    $("#unified-findings").querySelectorAll(".status-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = decodeURIComponent(btn.dataset.key || "");
        const f = findings.find((x) => findingKey(x) === key);
        if (f) setStatus(f);
      });
    });

    const filters = $("#finding-filters");
    filters.querySelectorAll(".file-tab").forEach((btn) => {
      const isStatus = !!btn.dataset.f;
      btn.classList.toggle("active", isStatus ? btn.dataset.f === filter : btn.dataset.sev === severity);
      btn.onclick = () => {
        if (isStatus) {
          window.__findingFilter = btn.dataset.f;
        } else {
          // Clicking the active severity chip again clears the filter.
          window.__findingSeverity = btn.dataset.sev === severity ? "" : btn.dataset.sev;
        }
        renderUnifiedFindings();
      };
    });

    const search = $("#finding-search");
    if (search) {
      let debounce = null;
      search.addEventListener("input", () => {
        clearTimeout(debounce);
        debounce = setTimeout(() => {
          window.__findingSearch = search.value;
          renderUnifiedFindings();
        }, 180);
      });
      // Keep focus and caret position while re-rendering on each keystroke.
      if (document.activeElement === search) {
        const caret = search.value.length;
        search.focus();
        try { search.setSelectionRange(caret, caret); } catch { /* not supported */ }
      }
    }
  }

  function activateView(view) {
    $$(".view-tab").forEach((t) => {
      const on = t.dataset.view === view;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
    });
    $$(".view-group").forEach((group) => {
      group.classList.toggle("is-active", group.dataset.view === view);
    });
    window.__activeView = view;
  }

  function initViews() {
    $$(".view-tab").forEach((tab) => {
      tab.addEventListener("click", () => activateView(tab.dataset.view));
    });
    window.ScriptSentryTriage = (f) => setStatus(f);
    activateView("overview");
  }

  function renderSummary() {
    const summary = payload.summary;
    const score = summary.overall_score || 0;
    const riskLabel = summary.risk_label || "LOW";
    const riskColor = summary.risk_color || "#22d3ee";

    const circ = 2 * Math.PI * 50;
    // overall_score is now an explainable 0-100 evidence-weighted score.
    const pct = Math.max(2, Math.min(100, score));
    const gauge = $("#gauge");
    gauge.style.stroke = riskColor;
    gauge.setAttribute("stroke", riskColor);
    gauge.style.strokeDasharray = `${(pct / 100) * circ} ${circ}`;

    $("#risk-label").textContent = riskLabel;
    $("#risk-label").style.color = riskColor;
    $("#risk-score").textContent = `Risk ${score}/100`;
    const chip = $("#risk-chip");
    const actionCount = summary.total_findings || 0;
    const obsCount = summary.total_observations || 0;
    chip.textContent = `${actionCount} action${actionCount === 1 ? "" : "s"} · ${obsCount} observation${obsCount === 1 ? "" : "s"}`;
    chip.style.background = riskColor;
    chip.style.color = "#071019";

    const metrics = [
      { label: "Files Analyzed", value: summary.total_files || 0, color: "#22d3ee" },
      { label: "Actionable Findings", value: actionCount, color: "#fb7185" },
      { label: "Confirmed Effects", value: (summary.risk_counts || {}).confirmed || 0, color: "#ff4d6d" },
      { label: "Risk Score /100", value: score, color: riskColor },
    ];

    $("#metrics").innerHTML = metrics
      .map(
        (m, i) => `<div class="card metric fade-up" style="animation-delay:${i * 0.08}s">
          <div class="value" data-target="${m.value}" style="color:${m.color}">0</div>
          <div class="label">${escapeHtml(m.label)}</div>
          <div class="spark"><i style="background:${m.color}"></i></div>
        </div>`
      )
      .join("");

    $$("#metrics .value").forEach((el) => {
      animateNumber(el, parseInt(el.dataset.target, 10) || 0);
    });

    const bars = summary.categories
      .slice()
      .sort((a, b) => b.value - a.value)
      .slice(0, 12);
    $("#category-bars").innerHTML = bars
      .map((c) => {
        const width = Math.max(3, Math.min(100, c.value * 18));
        return `<div class="category">
          <div class="name"><span>${ICONS[c.icon] || "•"} ${escapeHtml(c.label)}</span><b>${c.value}</b></div>
          <div class="cat-bar"><i style="--cat:${c.color};width:${width}%"></i></div>
        </div>`;
      })
      .join("");
  }

  function renderCharts() {
    renderDonut();
    renderRadar();
  }

  function renderDonut() {
    const chart = $("#donut-chart");
    const legend = $("#donut-legend");
    const data = payload.donut;
    const labels = data.labels || [];
    const values = data.values || [];
    const colors = data.colors || [];
    const total = values.reduce((a, b) => a + b, 0) || 1;
    const r = 75;
    const circ = 2 * Math.PI * r;
    let offset = 0;

    chart.innerHTML = "";
    if (labels.length === 0) {
      chart.innerHTML = `<text x="110" y="112" fill="#8ea2c1" text-anchor="middle">No detections</text>`;
      legend.innerHTML = "";
      return;
    }

    labels.forEach((label, i) => {
      const value = values[i];
      const frac = Math.max(0.012, value / total);
      const len = frac * circ;
      const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      circle.setAttribute("cx", "110");
      circle.setAttribute("cy", "110");
      circle.setAttribute("r", String(r));
      circle.setAttribute("fill", "none");
      circle.setAttribute("stroke", colors[i] || "#22d3ee");
      circle.setAttribute("stroke-width", "15");
      circle.setAttribute("stroke-dasharray", `${len} ${circ - len}`);
      circle.setAttribute("stroke-dashoffset", String(-offset));
      circle.setAttribute("stroke-linecap", "butt");
      const style = document.createElementNS("http://www.w3.org/2000/svg", "style");
      style.textContent = `@keyframes seg${i} { from { stroke-dashoffset: ${circ}; } to { stroke-dashoffset: ${-offset}; } }`;
      chart.appendChild(style);
      circle.style.animation = `seg${i} 1s ease both`;
      chart.appendChild(circle);
      offset += len;
    });

    legend.innerHTML = labels
      .map(
        (l, i) =>
          `<span><i style="background:${colors[i]}"></i>${escapeHtml(l)} · ${values[i]}</span>`
      )
      .join("");
  }

  /* The radar is a <canvas>: it has no intrinsic scaling, so its
   * backing store has to be rebuilt whenever its box changes. It used
   * to be drawn once and then stretched by CSS after a resize or a
   * rotation — the grid and labels drifted out of alignment with the
   * polygon. A ResizeObserver covers both cases that matter:
   *   - the viewport changing width
   *   - the Overview panel being hidden and re-shown by the view tabs
   *     (a display:none canvas measures 0 and must be redrawn)      */
  function initChartResponsiveness() {
    const canvas = $("#radar-chart");
    if (!canvas) return;

    const redraw = () => {
      if (canvas.clientWidth && payload && payload.radar) renderRadar();
    };

    if (typeof ResizeObserver !== "undefined") {
      let raf = 0;
      let lastWidth = 0;
      const observer = new ResizeObserver((entries) => {
        const width = Math.round(entries[0].contentRect.width);
        if (!width || width === lastWidth) return;
        lastWidth = width;
        cancelAnimationFrame(raf);
        raf = requestAnimationFrame(redraw);
      });
      observer.observe(canvas);
      return;
    }

    // Fallback for engines without ResizeObserver.
    let timer = 0;
    window.addEventListener("resize", () => {
      clearTimeout(timer);
      timer = setTimeout(redraw, 160);
    });
  }

  function renderRadar() {
    const canvas = $("#radar-chart");
    const ctx = canvas.getContext("2d");
    // Cap DPR: a 3x backing store on a phone costs memory and fill rate
    // for a chart that is 250px wide, with no visible gain.
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const width = canvas.clientWidth || 220;
    const height = canvas.clientHeight || 220;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const data = payload.radar;
    const labels = data.labels || [];
    const values = data.values || [];
    const n = labels.length;
    if (!n) return;

    /* The radius used to be min(w,h)/2 - 30: a constant that assumed a
     * roomy card. On a phone the labels are then drawn past the left
     * and right edges of the canvas and sliced in half.
     *
     * The reserve is now measured from the longest label at the real
     * font size, and it is budgeted per axis — a label at the top of
     * the chart only needs vertical room for one line of text, not
     * half its own width, so the plot does not shrink more than it
     * has to. */
    const labelFont = Math.max(9, Math.min(11, Math.round(Math.min(width, height) / 22)));
    const labelText = labels.map((label) => String(label).slice(0, 14));

    ctx.font = `${labelFont}px Inter, sans-serif`;
    let widest = 0;
    for (const text of labelText) widest = Math.max(widest, ctx.measureText(text).width);

    const gap = 12;
    const halfW = width / 2;
    const halfH = height / 2;
    const radius = Math.max(
      20,
      Math.min(halfW - widest / 2 - gap, halfH - labelFont - gap),
    );

    const cx = halfW;
    const cy = halfH;

    ctx.clearRect(0, 0, width, height);

    // grid rings
    for (let ring = 1; ring <= 4; ring++) {
      const rr = (radius * ring) / 4;
      ctx.beginPath();
      for (let i = 0; i <= n; i++) {
        const angle = (Math.PI * 2 * i) / n - Math.PI / 2;
        const x = cx + Math.cos(angle) * rr;
        const y = cy + Math.sin(angle) * rr;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = "rgba(142,162,193,0.16)";
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    // axes
    for (let i = 0; i < n; i++) {
      const angle = (Math.PI * 2 * i) / n - Math.PI / 2;
      const x = cx + Math.cos(angle) * radius;
      const y = cy + Math.sin(angle) * radius;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(x, y);
      ctx.strokeStyle = "rgba(142,162,193,0.16)";
      ctx.stroke();

      const lx = cx + Math.cos(angle) * (radius + gap);
      const ly = cy + Math.sin(angle) * (radius + gap);
      ctx.fillStyle = "#8ea2c1";
      ctx.font = `${labelFont}px Inter, sans-serif`;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(labelText[i], lx, ly);
    }

    // polygon
    ctx.beginPath();
    for (let i = 0; i < n; i++) {
      const angle = (Math.PI * 2 * i) / n - Math.PI / 2;
      const value = Math.min(100, values[i] || 0) / 100;
      const x = cx + Math.cos(angle) * radius * value;
      const y = cy + Math.sin(angle) * radius * value;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, width, height);
    grad.addColorStop(0, "rgba(34,211,238,0.22)");
    grad.addColorStop(1, "rgba(167,139,250,0.22)");
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.strokeStyle = "#22d3ee";
    ctx.lineWidth = 2;
    ctx.shadowBlur = 16;
    ctx.shadowColor = "#22d3ee";
    ctx.stroke();
    ctx.shadowBlur = 0;

    for (let i = 0; i < n; i++) {
      const angle = (Math.PI * 2 * i) / n - Math.PI / 2;
      const value = Math.min(100, values[i] || 0) / 100;
      const x = cx + Math.cos(angle) * radius * value;
      const y = cy + Math.sin(angle) * radius * value;
      ctx.beginPath();
      ctx.arc(x, y, 3, 0, Math.PI * 2);
      ctx.fillStyle = "#a5f3fc";
      ctx.fill();
    }
  }

  function renderTimeline() {
    const steps = payload.timeline || [];
    $("#timeline").innerHTML = steps
      .map(
        (s, i) => `
        <div class="step fade-up" style="animation-delay:${i * 0.1}s;color:${s.color}">
          <div class="step-ico" style="--step:${s.color}">${ICONS[s.icon] || "•"}</div>
          <div class="step-body">
            <div class="stage">${escapeHtml(s.stage)}</div>
            <div class="label">${escapeHtml(s.label)}</div>
            <div class="value" data-count="${s.value}" data-color="${s.color}">0</div>
          </div>
        </div>`
      )
      .join("");
    $$("#timeline .value").forEach((el) => animateNumber(el, parseInt(el.dataset.count, 10) || 0));
  }

  function renderScanSummary() {
    const panel = $("#scan-summary");
    if (!panel) return;
    const s = payload.scan_summary || {};
    const summary = payload.summary || {};
    const files = (payload.files || []).length;
    if (!Object.keys(s).length && summary.total_files != null) {
      panel.innerHTML = [
        ["Files analyzed", summary.total_files || files, "#22d3ee"],
        ["Bytes scanned", formatBytes(summary.bytes_scanned), "#38bdf8"],
        ["Runtime evidence", summary.runtime_status || "not_run", "#a78bfa"],
      ].map(([n, v, c]) => `<div class="finding-chip"><span class="chip-title" style="color:${c}">${escapeHtml(n)}</span><div>${escapeHtml(v)}</div></div>`).join("");
      return;
    }
    const skipped = Number(s.skipped_files || 0);
    const runtime = s.runtime_status || "not_run";
    const runtimeColor = s.runtime_captured ? "#34d399" : "#fbbf24";
    const chips = [
      ["Discovered links", s.total_discovered ?? files, "#22d3ee"],
      ["Files analyzed", s.total_files ?? files, "#38bdf8"],
      ["Skipped", skipped, skipped ? "#fb7185" : "#34d399"],
      ["Bytes scanned", formatBytes(s.bytes_scanned), "#a78bfa"],
      ["Bundle bytes", formatBytes(s.total_bytes), "#60a5fa"],
      ["Runtime", runtime, runtimeColor],
      ["Workers", s.max_workers || "-", "#60a5fa"],
      ["Hard cap hit", s.capped ? "yes" : "no", s.capped ? "#fb7185" : "#34d399"],
    ];
    const reasons = (s.skipped_reasons || []).slice(0, 6);
    panel.innerHTML = chips
      .map(([n, v, c]) => `<div class="finding-chip"><span class="chip-title" style="color:${c}">${escapeHtml(n)}</span><div>${escapeHtml(v)}</div></div>`)
      .join("") + (reasons.length ? `<div class="finding-chip" style="grid-column:1/-1"><span class="chip-title" style="color:#fb7185">Why some files were skipped</span><div>${reasons.map(escapeHtml).join(" · ")}</div></div>` : "");
  }

  function renderFiles() {
    const files = payload.files || [];
    const tabs = $("#file-tabs");
    const panel = $("#file-panel");

    if (files.length === 0) {
      tabs.innerHTML = "";
      panel.innerHTML = `<div class="finding-chip">No JavaScript discovered at this URL.</div>`;
      return;
    }

    tabs.innerHTML = files
      .map(
        (f, i) =>
          `<button class="file-tab ${i === 0 ? "active" : ""}" data-i="${i}" title="${escapeHtml(f.name)}">${escapeHtml(f.name)}</button>`
      )
      .join("");

    tabs.querySelectorAll(".file-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        tabs.querySelectorAll(".file-tab").forEach((t) => t.classList.remove("active"));
        tab.classList.add("active");
        renderFilePanel(files[parseInt(tab.dataset.i, 10)]);
      });
    });

    renderFilePanel(files[0]);
  }

  function renderFilePanel(file) {
    const panel = $("#file-panel");
    const density = [
      ["Secrets", file.secrets, "#ff4d6d"],
      ["Crypto Keys", file.keys, "#ff9f43"],
      ["IV / Nonce", file.ivs, "#ffd166"],
      ["Endpoints", file.endpoints, "#22d3ee"],
      ["API Calls", file.api_calls, "#38bdf8"],
      ["Storage", file.storage, "#a78bfa"],
      ["DOM / XSS", file.dom_risks, "#fb7185"],
      ["Runtime", file.suspicious, "#f97316"],
      ["Config", file.configs, "#fbbf24"],
      ["Decoded", file.decoded, "#34d399"],
      ["Tech Stack", file.tech, "#60a5fa"],
      ["Features", file.features, "#c084fc"],
      ["Data Flow", file.data_flow, "#818cf8"],
      ["Auth", file.auth, "#22d3ee"],
      ["Obfuscation", file.obfuscation, "#f472b6"],
      ["Dependencies", file.deps, "#a78bfa"],
      ["Transport", file.transport, "#38bdf8"],
      ["Methods", file.methods, "#fb7185"],
      ["Risk Signals", (file.signals || []).map((s) => s.title), "#ff4d6d"],
      ["Source Map", file.source_map && file.source_map.present ? [sourceMapChipText(file.source_map)] : [], "#60a5fa"],
      ["Analyzer Warnings", file.analysis_warnings || [], "#fbbf24"],
    ]
      .filter(([, items]) => items && items.length)
      .map(
        ([name, items, color]) => `
        <div class="finding-chip">
          <span class="chip-title" style="color:${color}">${escapeHtml(name)} · ${items.length}</span>
          ${items.map((it) => `<div>• ${escapeHtml(it)}</div>`).join("")}
        </div>`
      )
      .join("");

    const list = (file.findings || [])
      .map(
        (f, i) => `
        <li style="animation-delay:${i * 0.05}s">
          <span class="risk-dot" style="color:${file.color}"></span>
          <span>${escapeHtml(f)}</span>
        </li>`
      )
      .join("");

    const profile = [
      ["Size", `${file.size || 0} bytes`, "#22d3ee"],
      ["Lines", `${file.lines || 0}`, "#38bdf8"],
      ["Complexity", `${file.complexity || 0}`, "#a78bfa"],
      ["Imports", `${file.imports_count || 0}`, "#34d399"],
      ["Exports", `${file.exports_count || 0}`, "#60a5fa"],
      ["Functions", `${file.functions_count || 0}`, "#f472b6"],
      ["Classes", `${file.classes_count || 0}`, "#fbbf24"],
      ["Module", file.module_system || "unknown", "#818cf8"],
    ]
      .map(([n, v, c]) => `<div class="finding-chip"><span class="chip-title" style="color:${c}">${escapeHtml(n)}</span><div>${escapeHtml(v)}</div></div>`)
      .join("");

    panel.innerHTML = `
      <div class="finding-grid" style="margin-bottom:14px">${profile}</div>
      <div class="finding-grid">${density || `<div class="finding-chip">No structured findings for this file.</div>`}</div>
      <ul class="find-list">${list}</ul>
    `;
  }

  /* ---------------- Boot ---------------- */

  /* The dashboard is three pages sharing one script: `home/index.html` is the
   * landing page, `tool/index.html` hosts the console, and `changelog/index.html`
   * is generated from CHANGELOG.md.  Chrome (engine status, setup dialog,
   * scroll effects) runs on all of them; the analyzer wiring only runs where
   * the console markup actually exists. */
  function isToolPage() {
    return !!$("#code-input");
  }

  function init() {
    initParticles();
    initChrome();
    initChartResponsiveness();
    if (isToolPage()) {
      initTool();
    } else if (location.hash.startsWith("#scan=") && isLocalPage()) {
      // A hand-off link landed on a non-tool page. On the engine's own server
      // the console lives at "/", so carry the fragment over there.
      location.replace("/" + location.hash);
      return;
    }
    checkBackend().then((ok) => {
      scheduleEnginePoll();
      // A transferred scan needs pairing before it can start: open the setup
      // dialog once, with the token field ready, instead of waiting silently.
      if (!ok && pendingScanTransfer && !transferPrompted) {
        transferPrompted = true;
        openPrivacyModal();
      }
    });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && !backendConnected) checkBackend();
    });
    window.addEventListener("focus", () => {
      if (!backendConnected) checkBackend();
    });
  }

  function initTool() {
    initTabs();
    initViews();
    initUpload();

    // A scan handed off from the hosted page arrives in the #scan= fragment
    // (the fragment never leaves the browser, so the code/URL stays local).
    // Consume it once and let it run as soon as the engine is paired.
    const transfer = parseScanTransfer();
    if (transfer) {
      history.replaceState(null, "", location.pathname + location.search);
      pendingScanTransfer = transfer;
    }
    maybeRunPendingTransfer();

    // Paste / Upload sub-tab toggle inside the Paste Code pane.
    $$(".inline-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        $$(".inline-tab").forEach((t) => t.classList.remove("active"));
        tab.classList.add("active");
        const which = tab.dataset.input;
        $$('[data-input-pane]').forEach((pane) => {
          pane.hidden = pane.dataset.inputPane !== which;
        });
      });
    });
    // Samples are opt-in; never replace a transferred request with demo code.
    $("#analyze-code").addEventListener("click", analyzeCode);
    $("#analyze-url").addEventListener("click", analyzeUrl);
    const rescanBtn = $("#rescan-compare");
    if (rescanBtn) rescanBtn.addEventListener("click", rescanAndCompare);
    $("#export-html").addEventListener("click", () => exportReport("html"));
    $("#export-txt").addEventListener("click", () => exportReport("txt"));
    $("#export-csv").addEventListener("click", () => exportReport("csv"));
    $("#export-sarif").addEventListener("click", () => exportReport("sarif"));
    $("#export-openapi").addEventListener("click", () => exportReport("openapi"));
    $("#export-json").addEventListener("click", () => exportReport("json"));
    $("#load-sample").addEventListener("click", () => {
      $("#code-input").value = SAMPLE;
      $("#pane-code").scrollIntoView({ behavior: "smooth", block: "center" });
    });
    $("#close-modal").addEventListener("click", closePrivacyModal);
    $("#retry-backend").addEventListener("click", retryBackend);
    $("#cancel-scan").addEventListener("click", cancelCurrentJob);
    initStorageControls();
    const tokenField = $("#engine-token");
    if (tokenField) tokenField.value = apiToken();
    // Copy buttons in the setup modal (generic, per data-copy target).
    $$("[data-copy]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-copy");
        const node = target ? document.getElementById(target) : null;
        // Copy commands only: shell comments in the sample (e.g. "# downloads
        // & starts the engine on first run") explain the command in the UI but
        // should not end up in the terminal.
        const raw = node ? node.textContent : "";
        const code = raw
          .split("\n")
          .filter((line) => !/^\s*#/.test(line))
          .join("\n")
          .trim();
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(code);
        } else {
          const ta = document.createElement("textarea");
          ta.value = code;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
        const original = btn.textContent;
        btn.innerHTML = svgIcon("check") + " Copied";
        setTimeout(() => (btn.textContent = original), 1600);
      });
    });

    // Setup modal tabs (one-file launcher vs git clone).
    $$(".setup-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        $$(".setup-tab").forEach((t) => t.classList.remove("active"));
        tab.classList.add("active");
        const which = tab.dataset.setup;
        $$(".setup-pane").forEach((pane) => {
          pane.hidden = pane.dataset.setupPane !== which;
        });
      });
    });
    // Arrow-key navigation between the analysis views.
    const viewTabs = $$(".view-tab");
    viewTabs.forEach((tab, index) => {
      tab.addEventListener("keydown", (event) => {
        const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
        if (!step) return;
        event.preventDefault();
        const next = viewTabs[(index + step + viewTabs.length) % viewTabs.length];
        activateView(next.dataset.view);
        next.focus();
      });
    });

    // Restore the previous result of this tab, if there is one.
    if (restorePayload()) {
      renderDashboard();
      const meta = $("#result-meta");
      if (meta) meta.textContent += " · restored from this tab (reload cleared nothing, no re-scan needed)";
    }

    // Ctrl/Cmd+Enter runs the analysis for whichever pane is active.
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        if ($("#pane-code").classList.contains("active")) analyzeCode();
        else analyzeUrl();
      }
    });
  }

  // Escape closes the setup dialog on every page.
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closePrivacyModal();
  });

  document.addEventListener("DOMContentLoaded", init);
})();
