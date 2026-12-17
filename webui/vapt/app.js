/* ScriptSentry assessment workspace. Static, self-hosted, evidence-first. */
(() => {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  const API = window.SCRIPTSENTRY_API || window.location.origin;
  const TOKEN_KEY = "scriptsentry_token";

  const els = {
    target: $("#target-input"), auth: $("#auth-check"), start: $("#start-scan"), cancel: $("#cancel-scan"),
    progress: $("#vapt-progress"), label: $("#progress-label"), pct: $("#progress-pct"), fill: $("#progress-fill"),
    log: $("#vapt-log"), error: $("#vapt-error"), results: $("#results"), summary: $("#vapt-summary"),
    panels: { overview: $("#panel-overview"), recon: $("#panel-recon"), vuln: $("#panel-vuln"), fuzz: $("#panel-fuzz"), js: $("#panel-js"), evidence: $("#panel-evidence"), report: $("#panel-report") },
    history: $("#history-list"), engineText: $("#engine-status-text"), engineDot: $("#engine-dot"),
    scanTypeHint: $("#scan-type-hint"),
  };

  let jobId = null, pollTimer = null, lastResult = null, scanType = "full", busy = false;

  const SCAN_HINTS = {
    full: "Recon, web checks and content discovery. Add JavaScript analysis below when needed; coverage is not exhaustive.",
    recon: "DNS, headers, TLS, ports, tech fingerprint. Fast surface check.",
    vuln: "Security headers, TLS, CORS, XSS/SQLi checks, sensitive files.",
    fuzz: "Directory + parameter fuzzing and content discovery.",
    js: "JavaScript taint analysis only (legacy ScriptSentry mode).",
  };
  const SCAN_MODULES = {
    full: ["recon","vuln","fuzz"], recon: ["recon"], vuln: ["recon","vuln"],
    fuzz: ["recon","fuzz"], js: ["js"],
  };

  function token() { return sessionStorage.getItem(TOKEN_KEY) || ""; }
  function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c])); }
  function sevClass(s) { return "sev-" + String(s||"low").toLowerCase(); }

  async function api(path, opts = {}) {
    const res = await fetch(API + path, {
      ...opts,
      headers: { "Content-Type": "application/json", "X-ScriptSentry-Token": token(), ...(opts.headers||{}) },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || data.message || ("HTTP " + res.status));
    return data;
  }

  function setEngine(ok, text) {
    els.engineText.textContent = text;
    els.engineDot.style.background = ok ? "var(--success)" : "var(--danger)";
  }

  /* One-click pairing for local/demo engines.
   *
   * The secure default keeps the token out of /api/health. But when the
   * operator serves a demo engine (same host as the page, deliberately
   * exposed in a container or preview), requiring a hand-copied token makes
   * the console look broken. Such an engine advertises a demo token; it is
   * accepted ONLY after the page has verified it actually works, so a typo
   * or a stale value never lands in sessionStorage.
   */
  async function autoPair(hint) {
    if (!hint || token()) return;
    try {
      const probe = await fetch(API + "/api/history?limit=1", {
        headers: { "X-ScriptSentry-Token": String(hint) },
      });
      if (probe.ok) {
        sessionStorage.setItem(TOKEN_KEY, String(hint));
        const field = $("#token-field");
        if (field) { field.classList.add("is-paired"); field.open = false; }
        const hintEl = $("#token-hint");
        if (hintEl) hintEl.textContent = "Paired automatically by this engine (demo mode).";
      }
    } catch { /* automatic pairing is best-effort */ }
  }

  async function checkEngine() {
    try {
      const response = await fetch(API + "/api/health");
      if (!response.ok) throw new Error("Engine health unavailable");
      const h = await response.json();
      setEngine(true, "Engine " + (h.version || "") + " · reachable");
      await autoPair(h.demo_token);
      await probeAuth();
      if (token()) await refreshEngineHealth();
    } catch { setEngine(false, "Engine offline — run: python server.py"); }
  }

  async function probeAuth() {
    if (!token()) return;
    try {
      const res = await fetch(API + "/api/history?limit=1", {
        headers: { "X-ScriptSentry-Token": token() },
      });
      const field = $("#token-field");
      if (res.status === 401) {
        if (field) { field.classList.remove("is-paired"); field.open = true; }
        showError("Pairing token rejected — paste the token printed by server.py.");
      } else if (res.ok && field) {
        field.classList.add("is-paired"); field.open = false;
      }
    } catch { /* engine health already covers connection errors */ }
  }

  async function refreshEngineHealth() {
    try {
      const health = await api("/api/vapt/engines");
      const node = $("#engine-health");
      if (node) node.textContent = Object.entries(health.engines || {}).map(([name, d]) =>
        `${name}: ${d.status}${d.reason ? " — " + d.reason : ""}`).join(" · ");
    } catch (_) { /* scans also report availability; pairing may be pending */ }
  }

  async function saveToken() {
    const value = $("#pairing-token").value.trim();
    if (!value) { showError("Paste the pairing token printed by server.py."); return; }
    const button = $("#save-token");
    button.disabled = true;
    try {
      const response = await fetch(API + "/api/history?limit=1", { headers: { "X-ScriptSentry-Token": value } });
      if (!response.ok) throw new Error("Pairing rejected — check the token printed by server.py.");
      sessionStorage.setItem(TOKEN_KEY, value);
      $("#pairing-token").value = "";
      $("#token-field").classList.add("is-paired");
      $("#token-field").open = false;
      $("#token-hint").textContent = "Pairing verified. Token stored in this tab's sessionStorage only.";
      showError(""); validate();
      await refreshEngineHealth();
      await loadHistory();
    } catch (e) { showError(e.message || "Could not reach the engine to verify pairing."); }
    finally { button.disabled = false; }
  }

  let planNext = "target";
  function updatePlan() {
    const target = $("#plan-target");
    if (!target) return;
    const value = els.target.value.trim();
    const hasTarget = value.length >= 3;
    target.textContent = value || "Enter a URL or IP address";
    const modules = ["recon", "vuln", "fuzz", "js"].filter(key => $("#mod-" + key)?.checked);
    $$("[data-plan-module]").forEach(button => button.setAttribute("aria-pressed", String(modules.includes(button.dataset.planModule))));
    $("#plan-coverage-count").textContent = modules.length ? `${modules.length} module${modules.length === 1 ? "" : "s"} selected · click to adjust` : "Select at least one module";
    const profile = $("#profile-select")?.value || "balanced";
    $("#plan-profile").textContent = profile.charAt(0).toUpperCase() + profile.slice(1);
    $("#plan-engines").textContent = ["Native", ...["nmap", "nuclei"].filter(key => $("#engine-" + key)?.checked)].join(", ");
    $("#plan-access").textContent = $("#auth-enabled")?.checked ? "Supplied session" : "Unauthenticated";
    $("#plan-archive").textContent = $("#evidence-check")?.checked ? "Engine-local JSON" : "Not requested";
    const permission = els.auth.checked;
    const completed = Number(hasTarget) + Number(modules.length > 0) + Number(permission);
    $("#plan-count").textContent = `${completed} / 3 set`;
    $("#plan-meter").style.width = `${completed / 3 * 100}%`;
    [["target", hasTarget], ["coverage", modules.length > 0], ["permission", permission]].forEach(([key, done]) => {
      const step = $("#plan-step-" + key);
      step.classList.toggle("is-set", done);
      step.classList.toggle("is-current", !done && (key === "target" || (key === "coverage" && hasTarget) || (key === "permission" && hasTarget && modules.length > 0)));
    });
    $("#plan-permission").textContent = permission ? "Authorization acknowledged" : "Written authorization required";
    const incompatible = $("#auth-enabled")?.checked && (modules.includes("js") || $("#engine-nuclei")?.checked);
    planNext = !hasTarget ? "target" : !modules.length ? "coverage" : !permission ? "permission" : incompatible ? "access" : "run";
    const state = $("#plan-readiness");
    state.classList.toggle("is-ready", completed === 3 && !busy && !incompatible);
    state.textContent = busy ? "Assessment in progress. Changes apply to the next run." : !modules.length ? "Select at least one module." : incompatible ? "Authenticated scans cannot use JS or Nuclei. Adjust coverage or access." : completed === 3 ? "Scope configured. Ready to submit." : `${3 - completed} step${3 - completed === 1 ? "" : "s"} left. ${!hasTarget ? "Add your target." : "Confirm permission."}`;
    const next = $("#plan-next");
    next.textContent = busy ? "Assessment running…" : ({ target: "Add a target →", coverage: "Choose coverage →", permission: "Review authorization →", access: "Review access settings →", run: "Run assessment →" })[planNext];
    next.disabled = busy;
  }

  function focusPlanSetting(selector) {
    const field = $(selector);
    if (!field) return;
    let ancestor = field.parentElement;
    while (ancestor) { if (ancestor.tagName === "DETAILS") ancestor.open = true; ancestor = ancestor.parentElement; }
    field.scrollIntoView({ behavior: window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "center" });
    field.focus({ preventScroll: true });
  }

  function validate() {
    const ok = els.auth.checked && els.target.value.trim().length >= 3 && ["recon", "vuln", "fuzz", "js"].some(key => $("#mod-" + key)?.checked);
    els.start.disabled = busy || !ok;
    updatePlan();
  }
  function syncModules() {
    const mods = SCAN_MODULES[scanType] || [];
    $("#mod-recon").checked = mods.includes("recon");
    $("#mod-vuln").checked = mods.includes("vuln");
    $("#mod-fuzz").checked = mods.includes("fuzz");
    $("#mod-js").checked = mods.includes("js");
    els.scanTypeHint.textContent = SCAN_HINTS[scanType] || "";
    updatePlan();
  }

  function showError(msg) { els.error.textContent = msg; els.error.hidden = !msg; }
  function log(msg) { els.log.textContent += (els.log.textContent ? "\n" : "") + msg; els.log.scrollTop = els.log.scrollHeight; }

  function setProgress(pct, label, phase) {
    els.progress.hidden = false;
    els.fill.style.width = Math.max(0, Math.min(100, pct)) + "%";
    els.pct.textContent = Math.round(pct) + "%";
    $("#scan-progressbar")?.setAttribute("aria-valuenow", Math.max(0, Math.min(100, pct)));
    if (label) els.label.textContent = label;
    $$("#phase-steps li").forEach(li => {
      const p = li.dataset.phase;
      li.classList.toggle("is-active", p === phase);
      li.classList.toggle("is-done", PHASE_ORDER.indexOf(p) < PHASE_ORDER.indexOf(phase));
    });
  }
  const PHASE_ORDER = ["recon","vuln","fuzz","js","report"];

  // Triage separates a machine signal from an analyst-verified finding. The
  // engine already ships the state (and the fingerprint used to address it);
  // showing it is what makes the report a hand-off document rather than a
  // wall of alerts.
  const TRIAGE_LABEL = {
    open: "open", needs_review: "needs review", confirmed: "confirmed",
    false_positive: "false positive", informational: "informational",
  };

  function triageBadge(f) {
    const status = f.triage_status;
    if (!status) return "";
    const label = TRIAGE_LABEL[status] || status.replace(/_/g, " ");
    return `<span class="triage triage-${esc(status)}" title="Analyst triage state">${esc(label)}</span>`;
  }

  function triageControl(f) {
    if (!f.triage_fp) return '<p class="evidence-footnote">Triage persistence unavailable: no fingerprint supplied.</p>';
    const options = ["open", "needs_review", "confirmed", "false_positive", "informational"].map(st => `<option value="${st}"${st === (f.triage_status || "open") ? " selected" : ""}>${TRIAGE_LABEL[st]}</option>`).join("");
    return `<div class="triage-set"><label>Triage decision <select class="triage-select" data-triage-fp="${esc(f.triage_fp)}" data-prev="${esc(f.triage_status || "open")}">${options}</select></label>${f.triage_note ? `<span class="triage-note">${esc(f.triage_note)}</span>` : ""}</div>`;
  }

  let evidenceFindings = [], evidenceContext = {}, evidencePage = 0;
  function renderEvidenceReview(report, findings) {
    if (!els.panels.evidence) return;
    evidenceFindings = findings; evidenceContext = report; evidencePage = 0;
    const options = key => [...new Set(findings.map(f => String(f[key] || "unknown")))].sort().map(value => `<option value="${esc(value)}">${esc(value)}</option>`).join("");
    els.panels.evidence.innerHTML = `<div class="evidence-intro"><h3>Evidence review</h3><p>Inspect the observation before accepting the claim. Excerpts, coverage and analyst decisions are separate.</p></div>${window.ScriptSentryEvidence.coverage(report)}
      <div class="evidence-toolbar"><label>Search observations<input id="evidence-search" type="search" placeholder="Title, location, observation text or ID" /></label><label>Source engine<select id="evidence-engine"><option value="">All engines</option>${options("engine")}</select></label><label>Phase<select id="evidence-phase"><option value="">All phases</option>${options("phase")}</select></label><label>Excerpt state<select id="evidence-state"><option value="">All excerpts</option><option value="present">Excerpt supplied</option><option value="missing">No excerpt</option><option value="redacted">Redaction markers</option><option value="clipped">Display clipped</option></select></label></div>
      <p class="evidence-count" id="evidence-count" role="status" aria-live="polite"></p><div id="evidence-records"></div><div class="evidence-pagination"><button type="button" class="btn ghost" id="evidence-prev">Previous</button><span id="evidence-page"></span><button type="button" class="btn ghost" id="evidence-next">Next</button></div>`;
    ["evidence-search", "evidence-engine", "evidence-phase", "evidence-state"].forEach(id => $("#" + id)?.addEventListener(id === "evidence-search" ? "input" : "change", () => { evidencePage = 0; filterEvidence(); }));
    $("#evidence-prev")?.addEventListener("click", () => { evidencePage--; filterEvidence(true); });
    $("#evidence-next")?.addEventListener("click", () => { evidencePage++; filterEvidence(true); });
    filterEvidence();
  }
  function filterEvidence(focus = false) {
    const list = $("#evidence-records");
    if (!list) return;
    const query = ($("#evidence-search")?.value || "").trim().toLowerCase();
    const engine = $("#evidence-engine")?.value || "", phase = $("#evidence-phase")?.value || "", state = $("#evidence-state")?.value || "";
    const matches = evidenceFindings.filter(f => (!engine || String(f.engine || "unknown") === engine) && (!phase || String(f.phase || "unknown") === phase) && (!state || window.ScriptSentryEvidence.observation(f).state === state) && (!query || [f.title, f.id, f.evidence_id, f.location, f.file, f.evidence, f.severity, f.triage_status].map(window.ScriptSentryEvidence.text).join(" ").toLowerCase().includes(query)));
    const pages = Math.max(1, Math.ceil(matches.length / 25));
    evidencePage = Math.max(0, Math.min(pages - 1, evidencePage));
    const start = evidencePage * 25;
    $("#evidence-count").textContent = matches.length ? `Showing ${start + 1}–${Math.min(start + 25, matches.length)} of ${matches.length} matching observations. Counts are not a vulnerability tally; related observations remain separate.` : evidenceFindings.length ? "No observations match. Clear the filters to review other evidence." : "No finding observations supplied. Review collection coverage above; this does not establish that the target is secure.";
    list.innerHTML = matches.length ? matches.slice(start, start + 25).map(f => `<details class="evidence-record"><summary><span><b>${esc(f.title || f.id || "Untitled observation")}</b><span class="evidence-record-meta">${esc(f.engine || "Not supplied")} · ${esc(f.phase || "unknown")} · ${esc(f.severity || "Not supplied")} · ${esc(window.ScriptSentryEvidence.states[window.ScriptSentryEvidence.observation(f).state])}</span></span></summary>${window.ScriptSentryEvidence.details(f, { ...evidenceContext, kind: f.phase === "js" ? "js" : "assessment" })}${triageControl(f)}</details>`).join("") : '<div class="evidence-empty"><b>No observations to display</b><p>No missing or unavailable checks are converted into a clean result.</p></div>';
    $("#evidence-prev").disabled = evidencePage === 0;
    $("#evidence-next").disabled = evidencePage >= pages - 1;
    $("#evidence-page").textContent = `Page ${evidencePage + 1} of ${pages}`;
    if (focus) { list.setAttribute("tabindex", "-1"); list.focus(); }
  }

  function findingCard(f) {
    const sev = (f.severity || "LOW").toUpperCase();
    return `<div class="finding" data-severity="${esc(sev.toLowerCase())}">
      <div class="finding-head"><span class="sev ${sevClass(sev)}">${esc(sev)}</span>
        <div class="finding-identity"><h4>${esc(f.title || f.message || f.id || "Untitled observation")}</h4><p class="meta"><span class="fid">${esc(f.id || f.rule || "finding")}</span> · ${esc(f.engine || "Source not supplied")} · ${esc(f.confidence || "unknown")} confidence${f.cwe ? " · " + esc(f.cwe) : ""}</p></div>
        ${triageBadge(f)}
      </div>
      <div class="finding-actions">${window.ScriptSentryEvidence.disclosure(f, { ...evidenceContext, kind: f.phase === "js" ? "js" : "assessment" })}${triageControl(f)}</div>
    </div>`;
  }

  function renderResult(payload) {
    lastResult = payload;
    evidenceContext = payload.vapt || payload;
    els.results.hidden = false;
    const edit = $("#edit-setup");
    if ($("#workspace-title")) $("#workspace-title").textContent = "Assessment review";
    if (edit) { edit.hidden = false; document.body?.classList.add("is-reviewing"); edit.textContent = "Edit configuration ↗"; }
    const r = payload.vapt || payload;
    const counts = r.counts || {};
    const score = r.risk_score ?? r.risk?.score ?? "—";
    const verdict = r.risk?.verdict || r.verdict || "";
    els.summary.innerHTML = `
      <div class="summary-card"><div class="k">Risk score</div><div class="v">${esc(score)}</div><div class="s">${esc(verdict)} · 0–100</div></div>
      <div class="summary-card"><div class="k">Critical</div><div class="v sev-critical">${esc(counts.critical ?? 0)}</div><div class="s">needs action</div></div>
      <div class="summary-card"><div class="k">High</div><div class="v sev-high">${esc(counts.high ?? 0)}</div><div class="s">investigate first</div></div>
      <div class="summary-card"><div class="k">Medium / Low</div><div class="v">${esc((counts.medium ?? 0) + (counts.low ?? 0))}</div><div class="s">${esc(counts.medium ?? 0)} medium · ${esc(counts.low ?? 0)} low</div></div>
      <div class="summary-card"><div class="k">Target</div><div class="v" style="font-size:15px;word-break:break-all">${esc(r.target || payload.target || "")}</div><div class="s">${esc(r.scan_type === "full" ? "Combined assessment" : r.scan_type || "")} · ${esc(r.profile || "")}</div></div>`;

    const coverage = Object.entries(r.engines || {}).map(([name, d]) =>
      `${name}: ${d.status}${d.reason ? " — " + d.reason : ""}`).join(" · ");
    els.summary.innerHTML += `<div class="summary-card"><div class="k">Engine coverage</div><div class="s">${esc(coverage || "native")}</div>${(r.coverage_warnings || []).map(w => `<p class="meta">Warning: ${esc(w)}</p>`).join("")}</div>`;
    if (r.authentication) {
      const a = r.authentication;
      els.summary.innerHTML += `<div class="summary-card"><div class="k">Authentication check</div><div class="s">Preflight: ${a.preflight_verified ? "verified" : "not verified"} · End: ${a.end_verified ? "verified" : "not verified"}</div><p class="meta">Configured endpoint only; not every route or role. TRACE/PUT/DELETE probes excluded.</p></div>`;
    }
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, informational: 4 };
    const findings = [...(r.findings || [])].sort((a, b) => (order[String(a.severity).toLowerCase()] ?? 5) - (order[String(b.severity).toLowerCase()] ?? 5));
    renderEvidenceReview(r, findings);
    const byPhase = { recon: [], vuln: [], fuzz: [], js: [] };
    findings.forEach(f => { const k = (f.phase || "vuln").toLowerCase(); (byPhase[k] = byPhase[k] || []).push(f); });

    els.panels.overview.innerHTML = findings.length
      ? `<h3>Top findings (sorted by severity)</h3>` + findings.slice(0, 12).map(findingCard).join("")
      : `<p class="empty">No findings reported. Review engine coverage; this is not proof the target is secure.</p>`;
    const related = r.related_observations || [];
    if (related.length) els.panels.overview.innerHTML += `<h3>Related observations (not confirmation)</h3>` + related.map(g =>
      `<p class="meta"><code>${esc(g.location)}</code> · ${esc((g.engines || []).join(", "))} · ${esc(g.id)}</p>`).join("");
    els.panels.recon.innerHTML = (r.recon ? `<h3>Recon</h3><pre style="white-space:pre-wrap;font-size:13px;color:var(--muted)">${esc(JSON.stringify(r.recon, null, 2))}</pre>` : `<p class="empty">Recon was not run for this scan type.</p>`)
      + (byPhase.recon.length ? byPhase.recon.map(findingCard).join("") : "");
    els.panels.vuln.innerHTML = byPhase.vuln.length ? `<h3>Vulnerabilities (${byPhase.vuln.length})</h3>` + byPhase.vuln.map(findingCard).join("") : `<p class="empty">No vulnerability findings.</p>`;
    els.panels.fuzz.innerHTML = byPhase.fuzz.length ? `<h3>Fuzzing hits (${byPhase.fuzz.length})</h3>` + byPhase.fuzz.map(findingCard).join("") : `<p class="empty">No fuzzing findings reported. This does not prove undiscovered content is absent.</p>`;
    els.panels.js.innerHTML = byPhase.js.length ? `<h3>JS analysis (${byPhase.js.length})</h3>` + byPhase.js.map(findingCard).join("") : `<p class="empty">No JS findings, or JS analysis was not run.</p>`;
    els.panels.report.innerHTML = `<h3>Consolidated report</h3>
      <p style="color:var(--muted);font-size:13.5px;line-height:1.6">${esc(r.executive_summary || "Executive summary is generated with the report export.")}</p>
      <p style="color:var(--muted);font-size:13.5px">Use the Export buttons below to download HTML, TXT, JSON, or CSV.</p>`;
    applyFindingFilters();
    els.results.scrollIntoView({ behavior: window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  }

  async function poll() {
    if (!jobId) return;
    try {
      const s = await api("/api/vapt/status?job_id=" + encodeURIComponent(jobId));
      const job = s.job || s;
      const pct = job.percent ?? job.progress ?? 0;
      setProgress(pct, job.message || job.label || job.status || "Running…", job.phase || "");
      if (job.canceling) els.label.textContent = "Canceling…";
      if (job.status === "done") {
        const r = await api("/api/vapt/result?job_id=" + encodeURIComponent(jobId));
        stopPoll(); setProgress(100, "Done", "report");
        renderResult(r.payload || r); loadHistory();
        busy = false; validate(); els.cancel.hidden = true;
      } else if (["error","canceled"].includes(job.status)) {
        stopPoll(); setProgress(pct, job.status === "canceled" ? "Canceled" : "Failed", ""); showError(job.error || (job.status === "canceled" ? "Scan canceled." : "Scan failed.")); busy = false; validate(); els.cancel.hidden = true;
      }
    } catch (e) { showError(e.message); }
  }
  function stopPoll() { clearInterval(pollTimer); pollTimer = null; }

  async function startScan() {
    if (busy || !els.auth.checked || els.target.value.trim().length < 3) return;
    showError(""); els.log.textContent = ""; els.results.hidden = true;
    if ($("#edit-setup")) $("#edit-setup").hidden = true;
    document.body?.classList.remove("is-reviewing");
    const target = els.target.value.trim();
    const modules = ["recon","vuln","fuzz","js"].filter(m => $("#mod-" + m).checked);
    if (!modules.length) { showError("Select at least one module."); return; }
    busy = true; validate(); els.cancel.hidden = false;
    setProgress(2, "Starting…", "recon"); log("Target: " + target);
    try {
      await refreshEngineHealth();
      const engines = ["native", ...["nmap", "nuclei"].filter(e => $("#engine-" + e)?.checked)];
      const body = { target, scan_type: scanType, profile: $("#profile-select").value, modules, engines };
      if ($("#auth-enabled")?.checked) {
        if (modules.includes("js") || engines.includes("nuclei")) {
          throw new Error("Authenticated scanning: uncheck JS and Nuclei before submitting.");
        }
        const endpoint = new URL(API || window.location.origin, window.location.href);
        if (endpoint.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname)) {
          throw new Error("Send credentials only to an HTTPS or loopback scanner service.");
        }
        const headers = {};
        const bearer = $("#auth-bearer").value.trim();
        const cookie = $("#auth-cookie").value.trim();
        if (bearer) headers.Authorization = "Bearer " + bearer;
        if (cookie) headers.Cookie = cookie;
        body.auth = { headers, verify_path: $("#auth-verify-path").value.trim(), marker: $("#auth-marker").value };
        // Do not retain the submitted values in the DOM or local/session storage.
        ["#auth-bearer", "#auth-cookie", "#auth-marker"].forEach(id => { $(id).value = ""; });
      }
      // The rate limit is the one setting a cautious operator will reach for
      // first, so it must exist in the console and not only on the CLI.
      const rps = parseFloat($("#rps-input")?.value);
      if (Number.isFinite(rps) && rps > 0) body.rps = rps;
      if ($("#evidence-check")?.checked) body.evidence = true;
      const r = await api("/api/vapt/scan", { method: "POST", body: JSON.stringify(body) });
      jobId = r.job_id || r.job?.id;
      if (!jobId) throw new Error("Engine did not return a job id.");
      log("Job " + jobId + " started.");
      pollTimer = setInterval(poll, 1200); poll();
    } catch (e) { setProgress(0, "Not started", ""); showError(e.message); busy = false; validate(); els.cancel.hidden = true; }
  }

  async function cancelScan() {
    if (!jobId) return;
    els.cancel.disabled = true;
    try {
      await api("/api/vapt/cancel", { method: "POST", body: JSON.stringify({ job_id: jobId }) });
      els.label.textContent = "Cancel requested — waiting for engine…";
      // Keep polling: accepting cancellation is not the same as stopping work.
    } catch (e) { showError("Cancel request failed: " + e.message); }
    finally { els.cancel.disabled = false; }
  }

  /* History rows: created_at is a Unix timestamp from SQLite, which rendered
   * as "1796502802.858304" — unreadable. Show local time, and the finding
   * count, which is what actually distinguishes one scan from another. */
  function when(ts) {
    const n = Number(ts);
    if (!Number.isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString(undefined, {
      month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
    });
  }

  async function loadHistory() {
    try {
      const h = await api("/api/history?limit=10");
      const scans = h.scans || [];
      els.history.innerHTML = scans.length ? scans.map(s => `
        <div class="history-item"><span class="t">${esc(s.target || s.source || "—")}</span>
        <span class="m">${esc(s.mode || "")} · ${esc(when(s.created_at))} · ${esc(s.findings_total ?? 0)} finding(s)</span></div>`).join("")
        : `<p class="vapt-hint">No scans yet. Completed VAPT scans appear here.</p>`;
    } catch {
      els.history.innerHTML = `<p class="vapt-hint">History unavailable — pair the engine with the token printed by <code>server.py</code>.</p>`;
    }
  }

  async function exportReport(fmt) {
    if (!lastResult) return;
    try {
      const r = await fetch(API + "/api/vapt/report?format=" + fmt, {
        method: "POST", headers: { "Content-Type": "application/json", "X-ScriptSentry-Token": token() },
        body: JSON.stringify({ payload: lastResult }),
      });
      if (!r.ok) throw new Error("Export failed");
      const blob = await r.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "scriptsentry-vapt-report." + fmt;
      a.click(); URL.revokeObjectURL(a.href);
    } catch (e) { showError(e.message); }
  }

  function applyFindingFilters() {
    const search = ($("#finding-search")?.value || "").trim().toLowerCase();
    const severity = ($("#severity-filter")?.value || "").toLowerCase();
    const panel = $(".vapt-panel.is-active");
    let visible = 0, total = 0;
    $$(".vapt-panel .finding").forEach(card => {
      const actual = card.dataset.severity === "informational" ? "info" : card.dataset.severity;
      card.hidden = !((!search || card.textContent.toLowerCase().includes(search)) && (!severity || severity === actual));
      if (panel?.contains(card)) { total++; if (!card.hidden) visible++; }
    });
    const count = $("#filter-count");
    if (count) count.textContent = total ? `${visible} of ${total} findings in this tab` : "No finding cards in this tab";
  }
  $("#finding-search")?.addEventListener("input", applyFindingFilters);
  $("#severity-filter")?.addEventListener("change", applyFindingFilters);

  function activateTab(tab) {
    const findingToolbar = $(".findings-toolbar");
    if (findingToolbar) findingToolbar.hidden = tab.dataset.tab === "evidence";
    $$(".vapt-tabs .tab").forEach(x => {
      const active = x === tab;
      x.classList.toggle("is-active", active);
      x.setAttribute("aria-selected", String(active));
      x.tabIndex = active ? 0 : -1;
    });
    $$(".vapt-panel").forEach(x => x.classList.toggle("is-active", x.dataset.panel === tab.dataset.tab));
    applyFindingFilters();
  }
  function groupKeyboard(event, items) {
    const i = items.indexOf(event.currentTarget);
    const next = { ArrowRight: (i + 1) % items.length, ArrowLeft: (i + items.length - 1) % items.length, Home: 0, End: items.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault(); items[next].focus(); items[next].click();
  }
  $$(".vapt-tabs .tab").forEach(t => {
    t.addEventListener("click", () => activateTab(t));
    t.addEventListener("keydown", event => groupKeyboard(event, $$(".vapt-tabs .tab")));
  });

  // Radio buttons follow the ARIA roving-tabindex keyboard pattern.
  $$("#scan-type .pill").forEach(p => {
    p.tabIndex = p.classList.contains("is-active") ? 0 : -1;
    p.addEventListener("click", () => {
      $$("#scan-type .pill").forEach(x => {
        const active = x === p;
        x.classList.toggle("is-active", active);
        x.setAttribute("aria-checked", String(active));
        x.tabIndex = active ? 0 : -1;
      });
      scanType = p.dataset.type; syncModules();
    });
    p.addEventListener("keydown", event => groupKeyboard(event, $$("#scan-type .pill")));
  });

  // Triage is delegated: finding cards are re-rendered on every result, so a
  // per-card listener would be lost. The decision is persisted server-side
  // (core.triage) under the engine fingerprint, which is why it survives a
  // re-scan: the same finding keeps the same fingerprint.
  document.addEventListener("change", async (event) => {
    const select = event.target.closest?.(".triage-select");
    if (!select) return;
    const fp = select.dataset.triageFp;
    const status = select.value;
    const card = select.closest(".finding") || select.closest(".evidence-record");
    const note = card?.querySelector(".triage-note")?.textContent || "";
    const duplicates = $$(".triage-select").filter(node => node.dataset.triageFp === fp);
    duplicates.forEach(node => { node.disabled = true; });
    select.disabled = true;
    try {
      // api() already parses the body and throws on a non-2xx response.
      const data = await api("/api/triage", {
        method: "POST",
        body: JSON.stringify({ fingerprint: fp, status, note }),
      });
      if (data && data.ok === false) throw new Error(data.error || "Rejected");
      // Target the state badge explicitly. Severity pills use `.sev`, so a
      // `triage-<status>` class can only be the triage badge.
      const badge = card?.querySelector(
        ".triage-open, .triage-needs_review, .triage-confirmed, " +
        ".triage-false_positive, .triage-informational");
      const localStatus = card?.querySelector(".evidence-copy-status");
      if (localStatus) localStatus.textContent = "Triage decision saved. This is an analyst decision, not new scanner evidence.";
      select.dataset.prev = status;
      // Keep duplicate phase/overview/evidence controls and future pages in sync.
      evidenceFindings.filter(f => f.triage_fp === fp).forEach(f => { f.triage_status = status; });
      $$(".triage-select").filter(node => node.dataset.triageFp === fp).forEach(node => {
        node.value = status; node.dataset.prev = status;
        const owner = node.closest(".finding") || node.closest(".evidence-record");
        const state = owner?.querySelector("[data-evidence-triage-state]");
        if (state) state.textContent = "Analyst state: " + (TRIAGE_LABEL[status] || status);
        const pill = owner?.querySelector(".triage");
        if (pill) { pill.className = "triage triage-" + status; pill.textContent = TRIAGE_LABEL[status] || status; }
      });
      if (badge) {
        badge.className = "triage triage-" + status;
        badge.textContent = TRIAGE_LABEL[status] || status.replace(/_/g, " ");
      }
    } catch (err) {
      const localStatus = card?.querySelector(".evidence-copy-status");
      if (localStatus) localStatus.textContent = "Triage not saved: " + err.message;
      // Say so rather than leaving the control showing a decision that was
      // never recorded -- a silently lost triage note is worse than an error.
      select.value = select.dataset.prev || select.value;
      els.error.textContent = `Triage not saved: ${err.message}`;
      els.error.hidden = false;
    } finally {
      duplicates.forEach(node => { node.disabled = false; });
      select.disabled = false;
    }
  });

  $$("[data-export]").forEach(b => b.addEventListener("click", () => exportReport(b.dataset.export)));
  $("#save-token").addEventListener("click", saveToken);
  els.auth.addEventListener("change", validate);
  els.target.addEventListener("input", validate);
  els.start.addEventListener("click", startScan);
  els.cancel.addEventListener("click", cancelScan);
  $("#refresh-history").addEventListener("click", loadHistory);
  $("#engine-status")?.addEventListener("click", checkEngine);
  $$("[data-plan-focus]").forEach(button => button.addEventListener("click", () => focusPlanSetting(button.dataset.planFocus)));
  $$("[data-plan-module]").forEach(button => button.addEventListener("click", () => {
    const checkbox = $("#mod-" + button.dataset.planModule);
    if (!checkbox) return;
    checkbox.checked = !checkbox.checked;
    validate();
  }));
  $("#plan-next")?.addEventListener("click", () => {
    if (busy) return;
    if (planNext === "run") els.start.click();
    else focusPlanSetting({ target: "#target-input", coverage: "#mod-recon", permission: "#auth-check", access: "#auth-enabled" }[planNext]);
  });
  $("#edit-setup")?.addEventListener("click", () => {
    const reviewing = document.body.classList.toggle("is-reviewing");
    $("#workspace-title").innerHTML = reviewing ? "Assessment review" : 'Less noise.<br><span>More clarity.</span>';
    $("#edit-setup").textContent = reviewing ? "Edit configuration ↗" : "Back to results ↗";
    (reviewing ? els.results : els.target).focus?.();
    (reviewing ? els.results : $("#console")).scrollIntoView({ behavior: window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  });
  $$(".vapt-form input, .vapt-form select").forEach(input => {
    // Never mirror credential values; updatePlan reads only non-sensitive selections.
    input.addEventListener(input.type === "text" ? "input" : "change", validate);
  });

  // Chrome the console shares with the marketing page: the sticky header only
  // gets its background once `.is-stuck` is set, and the progress bar under it
  // is scaleX(0) until scrolled. That behaviour lives in the main app.js, which
  // this page does not load, so without it the nav stays transparent over
  // scrolled content forever.
  function initChrome() {
    const header = $("#site-header"), bar = $("#scroll-progress");
    let queued = false;
    const apply = () => {
      queued = false;
      header?.classList.toggle("is-stuck", window.scrollY > 8);
      if (!bar) return;
      const doc = document.documentElement;
      const max = doc.scrollHeight - window.innerHeight;
      const ratio = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
      bar.style.transform = `scaleX(${ratio})`;
    };
    window.addEventListener("scroll", () => {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(apply);
    }, { passive: true });
    window.addEventListener("resize", apply, { passive: true });
    apply();
  }

  // Boot order matters: history needs the pairing token, and the token is
  // obtained (or auto-paired) by checkEngine(). Firing both at once made the
  // history panel report "engine offline" on a perfectly healthy engine.
  initChrome(); syncModules(); validate();
  checkEngine()
    .catch(() => {})
    .then(() => loadHistory());
})();
