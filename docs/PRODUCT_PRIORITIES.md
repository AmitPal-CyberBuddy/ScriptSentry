# Product priorities

ScriptSentry should support one repeatable loop: authorize → assess → inspect
coverage and evidence → triage → remediate → retest. More scanner integrations
are less valuable than making that loop trustworthy. JavaScript analysis is a
**Beta supporting tool**, not a second assessment product.

## Available now

- Assessment-first workspace; optional JavaScript module and standalone Beta analyzer.
- Explicit engine availability/coverage and an authenticated native-scan option
  with configured endpoint verification. Authenticated JS and Nuclei remain unsupported.
- Evidence review with provenance, confidence, limitations, related observations,
  missing/redacted/clipped excerpts, text-only rendering and host-local archive status.
- Finding triage, scan history and portable report exports. Triage state is an
  analyst decision, not additional exploit evidence. Observation identity and
  archive hashes are not authenticity guarantees.

## Recommended next work — not implemented by the evidence UI

| Priority | Capability | Why it belongs / acceptance boundary |
| --- | --- | --- |
| P0 | First-class scope policy | Persist authorized origins, explicit exclusions, approval/expiry and probe policy; enforce across redirects, native checks and optional engines. Existing URL/SSRF safety checks are not a saved authorization contract. |
| P0 | Versioned evidence records & secure artifact retrieval | Capture method, engine/rule version, time, bounded request/response where actually available, truncation/redaction metadata and hashes. Add authenticated job-scoped artifact retrieval with path/symlink checks, retention/deletion and safe downloads. Do not expose arbitrary engine paths or claim lossless captures. |
| P0 | Reproducible engine coverage & accuracy fixtures | Pin engine/template versions; fixtures for true/false positives, partial failures, auth loss and redirect boundaries. Real Nuclei validation is still outstanding; UI fixtures are not scanner accuracy tests. |
| P1 | Retest and baseline comparison | Match stable observations across comparable scope, engine versions and auth contexts; distinguish fixed, new, unchanged and not-retested. A finding disappearing after a skipped phase must not become “fixed.” |
| P1 | Analyst context and handoff | Triage notes/history, assigned owner, remediation status and reproducible manual verification steps. Preserve who/when/context without turning an analyst confirmation into scanner proof. Keep credentials out of notes/exports by policy. |
| P1 | Coverage matrix and authenticated route/role testing | Show requested/run/skipped/failed checks by route and method; add deliberately scoped role comparisons. Configured endpoint auth checks do not establish route-wide access coverage. |
| P1 | Versioned OpenAPI intake | Turn approved API definitions into a bounded, previewable test plan; separate read-only checks from potentially state-changing probes, respect scope and budgets. Never auto-replay imported traffic. |
| P2 | CI baseline and machine-readable handoff | Document severity/confidence/triage-aware gates, suppressions with expiry, SARIF or ticket integrations. Partial scans should fail coverage gates, not produce a misleading green build. |
| P2 | Durable job recovery | Incremental checkpoints and explicit partial exports before adding scheduling or long recurring scans. Current archives are written after completion and cannot resume a killed scan. |

## Deliberately avoid for now

- A “verified” badge based only on engine agreement, confidence, or a hash.
- One-click exploit replay, arbitrary shell-command copy buttons or live HTML
  previews of target content inside evidence review.
- Blanket “authenticated coverage” claims; SSO/MFA/session refresh and JS/Nuclei
  auth transport need dedicated implementations and tests first.
- Dashboard metrics, compliance scores or additional integrations that obscure
  skipped checks and incomplete evidence.
