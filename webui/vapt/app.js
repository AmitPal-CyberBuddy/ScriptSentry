/* ScriptSentry VAPT console — minimal, must-haves only. */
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
    panels: { overview: $("#panel-overview"), recon: $("#panel-recon"), vuln: $("#panel-vuln"), fuzz: $("#panel-fuzz"), js: $("#panel-js"), report: $("#panel-report") },
    history: $("#history-list"), engineText: $("#engine-status-text"), engineDot: $("#engine-dot"),
    scanTypeHint: $("#scan-type-hint"),
  };

  let jobId = null, pollTimer = null, lastResult = null, scanType = "full";

  const SCAN_HINTS = {
    full: "Recon + vuln scan + fuzzing + JS analysis. Complete assessment.",
    recon: "DNS, headers, TLS, ports, tech fingerprint. Fast surface check.",
    vuln: "Security headers, TLS, CORS, XSS/SQLi checks, sensitive files.",
    fuzz: "Directory + parameter fuzzing and content discovery.",
    js: "JavaScript taint analysis only (legacy ScriptSentry mode).",
  };
  const SCAN_MODULES = {
    full: ["recon","vuln","fuzz","js"], recon: ["recon"], vuln: ["recon","vuln"],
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
        if (field) field.classList.add("is-paired");
        const hintEl = $("#token-hint");
        if (hintEl) hintEl.textContent = "Paired automatically by this engine (demo mode).";
      }
    } catch { /* automatic pairing is best-effort */ }
  }

  async function checkEngine() {
    try {
      const h = await fetch(API + "/api/health").then(r => r.json());
      setEngine(true, "Engine " + (h.version || "") + " · local");
      await autoPair(h.demo_token);
      await probeAuth();
    } catch { setEngine(false, "Engine offline — run: python server.py"); }
  }

  async function probeAuth() {
    if (!token()) return;
    try {
      const res = await fetch(API + "/api/history?limit=1", {
        headers: { "X-ScriptSentry-Token": token() },
      });
      if (res.status === 401) showError("Pairing token rejected — paste the token printed by server.py.");
    } catch { /* engine health already covers connection errors */ }
  }

  function saveToken() {
    const value = $("#pairing-token").value.trim();
    if (!value) { showError("Paste the pairing token printed by server.py."); return; }
    sessionStorage.setItem(TOKEN_KEY, value);
    $("#token-field").classList.add("is-paired");
    $("#token-hint").textContent = "Paired in this tab. Stored in sessionStorage only.";
    showError(""); validate();
  }

  function validate() {
    const ok = els.auth.checked && els.target.value.trim().length >= 3;
    els.start.disabled = !ok;
  }
  function syncModules() {
    const mods = SCAN_MODULES[scanType] || [];
    $("#mod-recon").checked = mods.includes("recon");
    $("#mod-vuln").checked = mods.includes("vuln");
    $("#mod-fuzz").checked = mods.includes("fuzz");
    $("#mod-js").checked = mods.includes("js");
    els.scanTypeHint.textContent = SCAN_HINTS[scanType] || "";
  }

  function showError(msg) { els.error.textContent = msg; els.error.hidden = !msg; }
  function log(msg) { els.log.textContent += (els.log.textContent ? "\n" : "") + msg; els.log.scrollTop = els.log.scrollHeight; }

  function setProgress(pct, label, phase) {
    els.progress.hidden = false;
    els.fill.style.width = Math.max(0, Math.min(100, pct)) + "%";
    els.pct.textContent = Math.round(pct) + "%";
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

  function findingCard(f) {
    const sev = (f.severity || "LOW").toUpperCase();
    const fp = f.triage_fp || "";
    const options = ["open", "needs_review", "confirmed", "false_positive", "informational"]
      .map(st => `<option value="${st}"${st === f.triage_status ? " selected" : ""}>${TRIAGE_LABEL[st]}</option>`)
      .join("");
    return `<div class="finding">
      <div class="finding-head"><span class="fid">${esc(f.id || f.rule || "finding")}</span>
      <span class="sev ${sevClass(sev)}">${esc(sev)}</span>
      <span class="meta">${esc(f.confidence || "")} · ${esc(f.cwe || f.owasp || "")}</span>
      ${triageBadge(f)}</div>
      <p><b>${esc(f.title || f.message || "")}</b></p>
      ${f.evidence ? `<p class="meta">Evidence: <code>${esc(f.evidence)}</code></p>` : ""}
      ${f.remediation ? `<p class="fix">Fix: ${esc(f.remediation)}</p>` : ""}
      ${fp ? `<p class="meta triage-set">Triage:
        <select class="triage-select" data-triage-fp="${esc(fp)}" aria-label="Triage state">${options}</select>
        ${f.triage_note ? `<span class="triage-note">${esc(f.triage_note)}</span>` : ""}</p>` : ""}
    </div>`;
  }

  function renderResult(payload) {
    lastResult = payload;
    els.results.hidden = false;
    const r = payload.vapt || payload;
    const counts = r.counts || {};
    const score = r.risk_score ?? r.risk?.score ?? "—";
    const verdict = r.risk?.verdict || r.verdict || "";
    els.summary.innerHTML = `
      <div class="summary-card"><div class="k">Risk score</div><div class="v">${esc(score)}</div><div class="s">${esc(verdict)} · 0–100</div></div>
      <div class="summary-card"><div class="k">Critical</div><div class="v sev-critical">${esc(counts.critical ?? 0)}</div><div class="s">needs action</div></div>
      <div class="summary-card"><div class="k">High</div><div class="v sev-high">${esc(counts.high ?? 0)}</div><div class="s">investigate first</div></div>
      <div class="summary-card"><div class="k">Medium / Low</div><div class="v">${esc((counts.medium ?? 0) + (counts.low ?? 0))}</div><div class="s">${esc(counts.medium ?? 0)} medium · ${esc(counts.low ?? 0)} low</div></div>
      <div class="summary-card"><div class="k">Target</div><div class="v" style="font-size:15px;word-break:break-all">${esc(r.target || payload.target || "")}</div><div class="s">${esc(r.scan_type || "")} · ${esc(r.profile || "")}</div></div>`;

    const findings = r.findings || [];
    const byPhase = { recon: [], vuln: [], fuzz: [], js: [] };
    findings.forEach(f => { const k = (f.phase || "vuln").toLowerCase(); (byPhase[k] = byPhase[k] || []).push(f); });

    els.panels.overview.innerHTML = findings.length
      ? `<h3>Top findings (sorted by severity)</h3>` + findings.slice(0, 12).map(findingCard).join("")
      : `<p class="empty">No findings. The target passed all enabled checks.</p>`;
    els.panels.recon.innerHTML = (r.recon ? `<h3>Recon</h3><pre style="white-space:pre-wrap;font-size:13px;color:var(--muted)">${esc(JSON.stringify(r.recon, null, 2))}</pre>` : `<p class="empty">Recon was not run for this scan type.</p>`)
      + (byPhase.recon.length ? byPhase.recon.map(findingCard).join("") : "");
    els.panels.vuln.innerHTML = byPhase.vuln.length ? `<h3>Vulnerabilities (${byPhase.vuln.length})</h3>` + byPhase.vuln.map(findingCard).join("") : `<p class="empty">No vulnerability findings.</p>`;
    els.panels.fuzz.innerHTML = byPhase.fuzz.length ? `<h3>Fuzzing hits (${byPhase.fuzz.length})</h3>` + byPhase.fuzz.map(findingCard).join("") : `<p class="empty">No fuzzing hits. No hidden directories or parameters found.</p>`;
    els.panels.js.innerHTML = byPhase.js.length ? `<h3>JS analysis (${byPhase.js.length})</h3>` + byPhase.js.map(findingCard).join("") : `<p class="empty">No JS findings, or JS analysis was not run.</p>`;
    els.panels.report.innerHTML = `<h3>Consolidated report</h3>
      <p style="color:var(--muted);font-size:13.5px;line-height:1.6">${esc(r.executive_summary || "Executive summary is generated with the report export.")}</p>
      <p style="color:var(--muted);font-size:13.5px">Use the Export buttons below to download HTML, TXT, JSON, or CSV.</p>`;
    els.results.scrollIntoView({ behavior: "smooth", block: "start" });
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
        els.start.disabled = false; els.cancel.hidden = true;
      } else if (["error","canceled"].includes(job.status)) {
        stopPoll(); showError(job.error || "Scan failed."); els.start.disabled = false; els.cancel.hidden = true;
      }
    } catch (e) { showError(e.message); }
  }
  function stopPoll() { clearInterval(pollTimer); pollTimer = null; }

  async function startScan() {
    showError(""); els.log.textContent = ""; els.results.hidden = true;
    const target = els.target.value.trim();
    const modules = ["recon","vuln","fuzz","js"].filter(m => $("#mod-" + m).checked);
    if (!modules.length) { showError("Select at least one module."); return; }
    els.start.disabled = true; els.cancel.hidden = false;
    setProgress(2, "Starting…", "recon"); log("Target: " + target);
    try {
      const body = { target, scan_type: scanType, profile: $("#profile-select").value, modules };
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
    } catch (e) { showError(e.message); els.start.disabled = false; els.cancel.hidden = true; }
  }

  async function cancelScan() {
    if (!jobId) return;
    try { await api("/api/vapt/cancel", { method: "POST", body: JSON.stringify({ job_id: jobId }) }); } catch {}
    stopPoll(); setProgress(0, "Canceled", ""); showError("Scan canceled."); els.start.disabled = false; els.cancel.hidden = true;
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

  // Tabs
  $$(".vapt-tabs .tab").forEach(t => t.addEventListener("click", () => {
    $$(".vapt-tabs .tab").forEach(x => x.classList.remove("is-active"));
    $$(".vapt-panel").forEach(x => x.classList.remove("is-active"));
    t.classList.add("is-active");
    document.querySelector(`[data-panel="${t.dataset.tab}"]`)?.classList.add("is-active");
  }));

  // Scan type pills
  $$("#scan-type .pill").forEach(p => p.addEventListener("click", () => {
    $$("#scan-type .pill").forEach(x => { x.classList.remove("is-active"); x.setAttribute("aria-checked","false"); });
    p.classList.add("is-active"); p.setAttribute("aria-checked","true");
    scanType = p.dataset.type; syncModules();
  }));

  // Triage is delegated: finding cards are re-rendered on every result, so a
  // per-card listener would be lost. The decision is persisted server-side
  // (core.triage) under the engine fingerprint, which is why it survives a
  // re-scan: the same finding keeps the same fingerprint.
  document.addEventListener("change", async (event) => {
    const select = event.target.closest?.(".triage-select");
    if (!select) return;
    const fp = select.dataset.triageFp;
    const status = select.value;
    const card = select.closest(".finding");
    const note = card?.querySelector(".triage-note")?.textContent || "";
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
      if (badge) {
        badge.className = "triage triage-" + status;
        badge.textContent = TRIAGE_LABEL[status] || status.replace(/_/g, " ");
      }
    } catch (err) {
      // Say so rather than leaving the control showing a decision that was
      // never recorded -- a silently lost triage note is worse than an error.
      select.value = select.dataset.prev || select.value;
      els.error.textContent = `Triage not saved: ${err.message}`;
      els.error.hidden = false;
    } finally {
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
  $("#nav-toggle")?.addEventListener("click", () => $("#site-nav")?.classList.toggle("is-open"));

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
