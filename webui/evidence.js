/* Shared, inert evidence rendering. No target requests, HTML previews or replay. */
(() => {
  "use strict";
  const LIMIT = 20000;
  const escape = value => String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  function text(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "string") return value;
    try { return JSON.stringify(value, null, 2) ?? ""; } catch { return "Unserializable evidence value"; }
  }
  function observation(finding) {
    const value = finding.evidence;
    const raw = Array.isArray(value) && value.length === 0 ? "" : text(value);
    const available = raw.trim().length > 0;
    const redacted = /\[redacted\]/i.test(raw);
    const clipped = raw.length > LIMIT;
    return { available, redacted, clipped, raw, display: raw.slice(0, LIMIT), state: !available ? "missing" : redacted ? "redacted" : clipped ? "clipped" : "present" };
  }
  const STATES = { missing: "No excerpt supplied", redacted: "Redaction markers present", clipped: "Display clipped", present: "Excerpt supplied" };
  function field(label, value) {
    const content = text(value);
    if (!content.trim()) return "";
    return `<div><dt>${escape(label)}</dt><dd>${escape(content.slice(0, 2000))}${content.length > 2000 ? " (display clipped)" : ""}</dd></div>`;
  }
  function block(label, value) {
    const content = text(value);
    if (!content.trim()) return "";
    return `<section class="evidence-section"><h4>${escape(label)}</h4><pre tabindex="0">${escape(content.slice(0, LIMIT))}</pre>${content.length > LIMIT ? '<p class="evidence-caution">Display clipped to 20,000 characters; the exported report may contain more.</p>' : ""}</section>`;
  }
  function details(f, context = {}) {
    const o = observation(f);
    const engine = text(f.engine) || (context.kind === "js" ? "JavaScript engine" : "");
    const run = context.engines?.[engine];
    const status = f.triage_status || f.status || "No analyst decision";
    const location = f.location || f.file || "";
    const coverage = run ? run.status || "Unknown" : context.kind === "js" ? "See analysis coverage; Beta output" : "";
    const missing = [["source engine", engine], ["phase / method", f.evidence_type || f.phase],
      ["confidence", f.confidence], ["location / file", location], ["observation ID", f.evidence_id],
      ["engine coverage", coverage], ["report timestamp", context.generated_at]].filter(([, value]) => !text(value).trim()).map(([label]) => label);
    const body = o.available
      ? `<div class="evidence-code-head"><span>Observation excerpt · text only</span><button type="button" class="btn ghost btn-sm" data-evidence-copy>Copy displayed excerpt</button></div><pre class="evidence-code" data-observation-text tabindex="0">${escape(o.display)}</pre>`
      : '<div class="evidence-empty"><b>No observation excerpt supplied</b><p>This finding has metadata only. Do not treat a missing excerpt as a negative test or a verified vulnerability. Review phase data or collect evidence during an authorized follow-up.</p></div>';
    const limits = Array.isArray(f.limitations) ? f.limitations : f.limitations ? [f.limitations] : [];
    return `<div class="evidence-observation">
      <div class="evidence-state-line"><span class="evidence-state">${STATES[o.state]}</span><span data-evidence-triage-state>Analyst state: ${escape(status)}</span></div>
      <dl class="evidence-metadata">${field("Source engine", engine)}${field("Phase / method", f.evidence_type || f.phase)}${field("Confidence", f.confidence)}${field("Location / file", location)}${f.line ? field("Source line", f.line) : ""}${f.via ? field("Source derivation", f.via) : ""}${field("Observation ID", f.evidence_id)}${field("Engine coverage", coverage)}${field("Report timestamp (not capture time)", context.generated_at)}</dl>
      ${missing.length ? `<details class="evidence-missing-metadata"><summary>Unavailable report metadata (${missing.length})</summary><p>The report did not include ${escape(missing.join(", "))}. These values are unknown, not successful checks.</p></details>` : ""}
      ${context.kind === "js" ? '<p class="evidence-caution">Beta JavaScript analysis: a static source-to-sink path is not proof of runtime execution. Runtime confirmation must be explicitly supported by the supplied observation.</p>' : ""}
      ${run?.status && run.status !== "complete" ? `<p class="evidence-caution">This engine reports ${escape(run.status)} coverage${run.reason ? ": " + escape(run.reason) : ""}. Available evidence does not fill gaps in coverage.</p>` : ""}
      ${body}
      ${o.redacted ? '<p class="evidence-caution">Redaction markers are present. Hidden values cannot be inspected here; this does not guarantee every secret or personal datum has been removed.</p>' : ""}
      ${o.clipped ? '<p class="evidence-caution">Display clipped to 20,000 characters. Copy includes only the displayed excerpt. Use the report export for the supplied payload; it cannot recover bytes the engine never captured.</p>' : ""}
      ${block("Source", f.source)}${block("Sink", f.sink)}${block("Source-to-sink path", f.flow)}
      ${limits.length ? `<section class="evidence-section"><h4>Analysis limitations</h4><ul>${limits.map(limit => `<li>${escape(text(limit).slice(0, 2000))}</li>`).join("")}</ul></section>` : ""}
      ${f.correlation_id ? `<p class="evidence-caution">Related observations: <code>${escape(text(f.correlation_id).slice(0, 2000))}</code>. Shared endpoint/service is not independent confirmation or proof of the same flaw.</p>` : ""}
      ${f.remediation ? `<section class="evidence-section"><h4>Suggested next action</h4><p>${escape(text(f.remediation).slice(0, 4000))}</p></section>` : ""}
      <p class="evidence-footnote">Excerpts may already be bounded or transformed by the engine. No full request/response, archive integrity, per-route authentication or exploit proof is implied. Observation IDs identify content; they are not signatures.</p>
      <p class="evidence-copy-status" role="status" aria-live="polite"></p>
    </div>`;
  }
  function disclosure(f, context = {}) {
    return `<details class="evidence-disclosure"><summary>Inspect evidence <span>${STATES[observation(f).state]}</span></summary>${details(f, context)}</details>`;
  }
  function coverage(report) {
    const engines = report.engines && typeof report.engines === "object" ? Object.entries(report.engines) : [];
    const archive = report.evidence && typeof report.evidence === "object" ? report.evidence : null;
    const files = Array.isArray(archive?.files) ? archive.files : [];
    const failures = Array.isArray(archive?.failed_phases) ? archive.failed_phases : [];
    const warnings = Array.isArray(report.coverage_warnings) ? report.coverage_warnings : [];
    let archiveState = "No archive metadata supplied";
    if (archive) archiveState = archive.written === false || archive.error || failures.length ? "Archive reports errors or failed phases" : files.length ? "Archive files reported · integrity not checked here" : "No archive files reported";
    return `<div class="evidence-context-grid"><details><summary><strong>Collection &amp; coverage</strong><small>${engines.length ? engines.map(([name, run]) => escape(name) + ": " + escape(run?.status || "Unknown")).join(" · ") : "Coverage not supplied"}${warnings.length ? " · " + warnings.length + " coverage warning(s)" : ""}</small></summary><div>
      ${engines.length ? `<dl class="evidence-coverage">${engines.map(([name, run]) => field(name, `${run?.status || "Unknown"}${run?.reason ? " — " + text(run.reason) : ""}`)).join("")}</dl>` : '<p>Engine coverage was not supplied. Do not infer successful checks from an empty finding list.</p>'}
      ${Array.isArray(report.modules) ? `<p>Requested modules: ${escape(report.modules.join(", ") || "none reported")}. Unselected modules were not assessed.</p>` : ""}
      ${report.status ? `<p>Reported scan state: ${escape(report.status)}. Canceled, failed or partial work must not be interpreted as complete coverage.</p>` : ""}
      ${warnings.length ? `<ul class="evidence-warning-list">${warnings.map(w => `<li>${escape(text(w).slice(0, 2000))}</li>`).join("")}</ul>` : ""}
      ${report.authentication ? `<p class="evidence-caution">Authentication: preflight ${report.authentication.preflight_verified ? "verified" : "not verified"}; end ${report.authentication.end_verified ? "verified" : "not verified"}. Configured endpoint only, not every route or role.</p>` : '<p>No authentication verification metadata supplied. This is not a claim that every route was tested anonymously or authenticated.</p>'}
      </div></details><details><summary><strong>Server-side archive</strong><small class="${archive?.written === false || archive?.error || failures.length ? "evidence-summary-warning" : ""}">${archiveState}</small></summary><div>
      ${archive?.directory ? `<p class="evidence-path-text">Engine path (not a browser download): <code>${escape(text(archive.directory).slice(0, 2000))}</code></p>` : ""}
      ${archive?.generated_at ? `<p>Archive manifest timestamp: ${escape(text(archive.generated_at))} (not capture time).</p>` : ""}
      ${files.length ? `<details><summary>Reported archive files (${files.length})</summary><ul>${files.map(file => `<li><code>${escape(text(file).slice(0, 2000))}</code></li>`).join("")}</ul></details>` : ""}
      ${failures.length ? `<p class="evidence-caution">Failed phases: ${escape(failures.map(text).join(", "))}</p>` : ""}${archive?.error ? `<p class="evidence-caution">${escape(text(archive.error).slice(0, 2000))}</p>` : ""}
      <p>The browser reviews report excerpts, not arbitrary files on the engine. Enable “Keep raw evidence” before a future scan to request an archive.</p><p>On the engine, verify a retained directory with <code>python -m core.vapt_evidence DIR</code>. Hash checks detect changed/missing bytes; they do not prove authenticity. No checkpoint resume or browser archive verification is implemented.</p>
      </div></details></div>`;
  }
  window.ScriptSentryEvidence = Object.freeze({ text, observation, details, disclosure, coverage, escape, states: STATES });
  document.addEventListener("click", async event => {
    const button = event.target.closest?.("[data-evidence-copy]");
    if (!button) return;
    const container = button.closest(".evidence-observation");
    const node = container?.querySelector("[data-observation-text]");
    const status = container?.querySelector(".evidence-copy-status");
    if (!node || !status) return;
    button.disabled = true;
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(node.textContent);
      status.textContent = "Displayed excerpt copied. Review for sensitive data before sharing.";
    } catch {
      status.textContent = "Copy unavailable or denied. Select the displayed text and copy manually.";
    } finally { button.disabled = false; }
  });
})();
