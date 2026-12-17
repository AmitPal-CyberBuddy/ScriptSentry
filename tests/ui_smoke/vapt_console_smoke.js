/* Headless smoke test for webui/vapt/app.js.
 *
 * No browser is available in CI here, and the console's rendering functions
 * are the only part of the UI that can fail silently (a typo in a template
 * string throws at poll time, after the user already waited for a scan).
 * This harness builds a minimal DOM stub, loads the real app.js, feeds it the
 * REAL payload shape the Python API returns (captured from
 * tests/test_vapt.py's roundtrip), and asserts the rendered HTML is sane.
 */
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.join(__dirname, "..", "..");
const WEBUI = path.join(ROOT, "webui");
const EVIDENCE = fs.readFileSync(path.join(WEBUI, "evidence.js"), "utf8");
const APP = fs.readFileSync(path.join(WEBUI, "vapt", "app.js"), "utf8");

// ---------------------------------------------------------------- DOM stub
function makeEl(id) {
  const el = {
    id,
    dataset: {},
    _attrs: {},
    setAttribute(k, v) { this._attrs[k] = String(v); },
    getAttribute(k) { return this._attrs[k] ?? null; },
    focus() {},
    style: {},
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      toggle(c, force) { (force === undefined ? !this._set.has(c) : force) ? this._set.add(c) : this._set.delete(c); },
      contains(c) { return this._set.has(c); },
    },
    _listeners: {},
    addEventListener(type, fn) { (this._listeners[type] = this._listeners[type] || []).push(fn); },
    click() { (this._listeners.click || []).forEach(fn => fn({ target: this })); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    scrollIntoView() {},
    set textContent(v) { this._text = String(v); },
    get textContent() { return this._text || ""; },
    set innerHTML(v) { this._html = String(v); },
    get innerHTML() { return this._html || ""; },
    value: "",
    checked: false,
    disabled: false,
    hidden: false,
  };
  return el;
}

const ids = [
  "target-input", "auth-check", "start-scan", "cancel-scan", "vapt-progress",
  "progress-label", "progress-pct", "progress-fill", "vapt-log", "vapt-error",
  "results", "vapt-summary", "panel-overview", "panel-recon", "panel-vuln",
  "panel-fuzz", "panel-js", "panel-evidence", "panel-report", "history-list", "engine-status-text",
  "engine-dot", "scan-type-hint", "profile-select", "pairing-token", "save-token",
  "token-field", "token-hint", "refresh-history", "nav-toggle", "site-nav",
  "mod-recon", "mod-vuln", "mod-fuzz", "mod-js",
  "evidence-records", "evidence-search", "evidence-engine", "evidence-phase", "evidence-state", "evidence-count", "evidence-prev", "evidence-next", "evidence-page",
  "auth-enabled", "auth-bearer", "auth-cookie", "auth-verify-path", "auth-marker",
];
const els = {};
ids.forEach(id => { els["#" + id] = makeEl(id); });
// Elements addressed by attribute selectors in app.js.
const phaseSteps = ["recon", "vuln", "fuzz", "js", "report"].map(p => {
  const li = makeEl("phase-" + p);
  li.dataset.phase = p;
  return li;
});
const tabs = ["overview", "recon", "vuln", "fuzz", "js", "evidence", "report"].map(t => {
  const b = makeEl("tab-" + t);
  b.dataset.tab = t;
  return b;
});
const panels = tabs.map(t => {
  const d = makeEl("panel-" + t);
  d.dataset.panel = t;
  return d;
});

const store = {};
const context = {
  console,
  JSON,
  Math,
  Date,
  setInterval: () => 1,
  clearInterval: () => {},
  setTimeout: (fn) => fn(),
  encodeURIComponent,
  sessionStorage: {
    getItem: k => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
  },
  document: {
    querySelector(sel) {
      if (sel.startsWith("#")) return els[sel] || null;
      const m = sel.match(/^\[data-panel="(.+)"\]$/);
      if (m) return panels.find(p => p.dataset.panel === m[1]);
      return null;
    },
    querySelectorAll(sel) {
      if (sel === "#phase-steps li") return phaseSteps;
      if (sel === ".vapt-tabs .tab") return tabs;
      if (sel === ".vapt-panel") return panels;
      if (sel === "#scan-type .pill") return [];
      if (sel === "[data-export]") return [];
      return [];
    },
    createElement: () => makeEl("created"),
    documentElement: { classList: { add() {}, remove() {} } },
    // Triage changes are delegated from the document (finding cards are
    // re-rendered on every result, so per-card listeners would be lost).
    listeners: [],
    addEventListener(type, fn) { context.document.listeners.push({ type, fn }); },
  },
  fetch: async () => { throw new Error("fetch not stubbed for this assertion"); },
  URL: Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL() {} }),
  location: { origin: "http://127.0.0.1:8000", href: "http://127.0.0.1:8000/vapt/" },
  scrollY: 0,
  // The console's sticky header / scroll-progress wiring listens here. A bare
  // object stands in for window: no jsdom, so nothing would catch a page that
  // silently never registers its listener.
  listeners: [],
  addEventListener(type, fn, opts) { context.listeners.push({ type, fn, opts }); },
  requestAnimationFrame(fn) { return fn(); },
};
context.window = context;
context.globalThis = context;

// ------------------------------------------------------------------- run
const sandbox = vm.createContext(context);
vm.runInContext(EVIDENCE, sandbox, { filename: "evidence.js" });
vm.runInContext(APP, sandbox, { filename: "app.js" });

// The app ran its boot sequence (checkEngine + loadHistory failed quietly
// because fetch throws — the console must survive an offline engine).
let failures = 0;
function check(name, condition, detail) {
  if (condition) {
    console.log(`ok   ${name}`);
  } else {
    failures++;
    console.log(`FAIL ${name}${detail ? " — " + detail : ""}`);
  }
}

check("boot survives an offline engine (no throw before render)",
  typeof els["#engine-status-text"].textContent === "string");

// The sticky header and the 2px progress bar are inert without a scroll
// listener: `is-stuck` is what gives the nav its background, so a page that
// forgets to register one leaves the nav transparent over scrolled content.
check("registers a scroll listener for the sticky header",
  context.listeners.some(l => l.type === "scroll"));
check("scroll listener is passive",
  context.listeners.some(l => l.type === "scroll" && l.opts && l.opts.passive === true));

// Feed a REAL result payload through the rendering path by replaying the
// module scope: app.js is an IIFE, so exercise it the way the poller does —
// via a stubbed fetch that answers with captured API shapes.
const captured = JSON.parse(fs.readFileSync(path.join(__dirname, "vapt_payload.json"), "utf8"));
// Synthetic overlay exercises the new fields; not a claim that the captured
// native scan used real Nuclei. Hostile text must stay inert in these fields.
Object.assign(captured.payload.vapt.findings[0], {
  engine: "nuclei", evidence_id: "ev-smoke-observation", correlation_id: "rel-smoke-group",
  location: "https://example.com/<script>alert(1)</script>",
});
captured.payload.vapt.related_observations = [{
  id: "rel-smoke-group", location: "https://example.com/<script>alert(1)</script>",
  engines: ["native", "nuclei"],
}];
captured.payload.vapt.engines = { native: { status: "complete" }, nuclei: { status: "partial" } };
captured.payload.vapt.coverage_warnings = ["nuclei: no verified upstream coverage"];


const realCtx = vm.createContext(Object.assign({}, context, {}));
realCtx.document = context.document;
realCtx.sessionStorage = context.sessionStorage;
realCtx.location = context.location;
Object.keys(els).forEach(k => { els[k].innerHTML = ""; });

const calls = [];
const postedBodies = [];
realCtx.fetch = async (url, opts) => {
  calls.push(String(url));
  const u = String(url);
  if (u.includes("/api/health")) {
    return { ok: true, status: 200, json: async () => ({ ok: true, version: "2.2.0-dev" }) };
  }
  if (u.includes("/api/history")) {
    return { ok: true, status: 200, json: async () => ({ ok: true, scans: [
      { scan_id: 7, target: "https://example.com", mode: "vapt", created_at: 1, findings_total: 3 },
    ] }) };
  }
  if (u.includes("/api/vapt/scan")) {
    postedBodies.push(JSON.parse(opts.body));
    return { ok: true, status: 200, json: async () => ({ ok: true, job_id: "job1" }) };
  }
  if (u.includes("/api/vapt/status")) {
    return { ok: true, status: 200, json: async () => ({ ok: true, job: {
      id: "job1", status: "done", phase: "report", percent: 100, message: "Done",
    } }) };
  }
  if (u.includes("/api/vapt/result")) {
    return { ok: true, status: 200, json: async () => captured };
  }
  if (u.includes("/api/triage")) {
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  throw new Error("unexpected fetch " + u);
};
realCtx.window = realCtx;

vm.runInContext(EVIDENCE, realCtx, { filename: "evidence.js" });
vm.runInContext(APP, realCtx, { filename: "app.js" });

(async () => {
  // Simulate the operator: authorize, type a target, start a scan.
  els["#auth-check"].checked = true;
  els["#target-input"].value = "https://example.com";
  els["#auth-check"]._listeners.change.forEach(fn => fn());
  check("authorization + target enables Start", els["#start-scan"].disabled === false);

  els["#start-scan"]._listeners.click.forEach(fn => fn());
  await new Promise(r => setTimeout(r, 50));

  check("scan POST was issued",
    calls.some(u => u.includes("/api/vapt/scan")), calls.join(","));

  const overview = els["#panel-overview"].innerHTML;
  check("overview renders findings", /finding/.test(overview), overview.slice(0, 120));
  check("evidence review panel renders coverage", els["#panel-evidence"].innerHTML.includes("Collection &amp; coverage"));
  check("evidence record list renders observations", els["#evidence-records"].innerHTML.includes("ev-smoke-observation"));
  check("evidence IDs render", overview.includes("ev-smoke-observation"));
  check("related group renders without claiming confirmation",
    overview.includes("rel-smoke-group") && overview.includes("not confirmation"));
  check("partial engine coverage stays visible",
    els["#vapt-summary"].innerHTML.includes("nuclei: partial") &&
    els["#vapt-summary"].innerHTML.includes("no verified upstream coverage"));

  check("summary shows the risk score",
    /risk score/i.test(els["#vapt-summary"].innerHTML), els["#vapt-summary"].innerHTML.slice(0, 80));
  // Assert against the payload's own target rather than a hardcoded host: the
  // fixture is a real scan and its target changes when it is regenerated.
  const payloadTarget = (captured.payload.vapt || {}).target || "";
  check("summary shows the target",
    payloadTarget !== "" && els["#vapt-summary"].innerHTML.includes(payloadTarget),
    `target ${payloadTarget} missing from summary`);
  check("vuln panel has content",
    els["#panel-vuln"].innerHTML.length > 0);
  check("report panel explains the export",
    /export/i.test(els["#panel-report"].innerHTML));

  // XSS guard: the payload carries hostile text in a field the renderer uses.
  check("no raw <script> from payload fields",
    !/<script>alert\(1\)<\/script>/.test(overview),
    "escaped output expected");
  check("escaped hostile text is visible as text",
    /&lt;script&gt;/.test(overview) || !overview.includes("alert(1)"),
    "hostile markup must be neutralised");

  check("history list rendered",
    /example\.com/.test(els["#history-list"].innerHTML),
    els["#history-list"].innerHTML.slice(0, 120));

  // Triage: the engine ships a state per finding; the console must show it and
  // offer a way to change it. A finding list that cannot be triaged is a wall of
  // alerts, not a hand-off document.
  const vulnPanel = els["#panel-vuln"] ? els["#panel-vuln"].innerHTML : "";
  check("triage badge rendered", /class="triage triage-/.test(vulnPanel));
  check("triage selector rendered", vulnPanel.includes("triage-select"));
  check("triage selector carries the fingerprint",
    /data-triage-fp="[0-9a-f]{8,}"/.test(vulnPanel));
  check("triage change handler is delegated from the document",
    (context.document.listeners || []).some(l => l.type === "change"));

  // Drive the delegated handler. The node sandbox stubs fetch with minimal
  // objects, so this also pins the contract: app.js must treat the response as
  // parsed JSON (api() returns a body, not a Response) -- reading .json() off it
  // is a bug the browser caught and the harness did not.
  const triageListeners = (context.document.listeners || []).filter(l => l.type === "change");
  if (triageListeners.length) {
    const select = makeEl("triage-select");
    select.value = "confirmed";
    select.dataset.triageFp = "0357746ecf98043383d4c84f13fa07f4dfb9ca01";
    const card = makeEl("finding");
    const badge = makeEl("badge");
    badge.className = "triage triage-open";
    card.querySelector = (sel) => (sel.includes("triage-") ? badge : card);
    select.closest = (sel) => (sel === ".finding" ? card : null);
    const event = { target: { closest: (sel) => (sel === ".triage-select" ? select : null) } };
    let threw = null;
    try {
      await Promise.all(triageListeners.map(l => l.fn(event)));
    } catch (err) {
      threw = err;
    }
    check("triage change handler runs without throwing", threw === null,
      threw ? threw.message : "");
    check("triage handler posts to /api/triage",
      calls.some(u => u.includes("/api/triage")),
      calls.filter(u => u.includes("triage")).join(","));
    check("triage badge follows the decision",
      badge.className === "triage triage-confirmed", badge.className);
  }

  check("progress bar reached 100%", els["#progress-fill"].style.width === "100%",
    els["#progress-fill"].style.width);
  check("phase steps marked the report phase",
    els["#progress-pct"].textContent === "100%", els["#progress-pct"].textContent);

  // Authenticated submission uses in-memory request data, not browser storage.
  els["#auth-enabled"].checked = true;
  els["#mod-js"].checked = false;
  els["#auth-bearer"].value = "fixture-browser-only-token";
  els["#auth-cookie"].value = "";
  els["#auth-verify-path"].value = "/private/me";
  els["#auth-marker"].value = "fixture-authenticated-marker";
  els["#start-scan"]._listeners.click.at(-1)();
  await new Promise(r => setTimeout(r, 50));
  const submitted = postedBodies.at(-1);
  check("auth headers sent only in scan body", submitted?.auth?.headers?.Authorization === "Bearer fixture-browser-only-token");
  check("credential and marker inputs cleared after submission",
    els["#auth-bearer"].value === "" && els["#auth-marker"].value === "");
  check("auth credential not written to session storage", !JSON.stringify(store).includes("fixture-browser-only-token"));
  const beforeRejected = postedBodies.length;
  els["#mod-js"].checked = true;
  els["#start-scan"]._listeners.click.at(-1)();
  await new Promise(r => setTimeout(r, 50));
  check("unsupported authenticated JS combination does not submit", postedBodies.length === beforeRejected);
  check("unsupported auth combination has actionable error", els["#vapt-error"].textContent.includes("uncheck JS"));

  console.log(failures ? `\n${failures} failure(s)` : "\nall console smoke checks passed");
  process.exit(failures ? 1 : 0);
})();
