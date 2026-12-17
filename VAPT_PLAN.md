# ScriptSentry VAPT — Build Plan

**Goal:** Transform ScriptSentry from a JS-only analyzer into a complete **Vulnerability Assessment & Penetration Testing (VAPT) tool** suitable as a resume project for **Penetration Tester / Application Security Consultant / Associate Security Analyst (VAPT)** roles.

**Principles:**
- Self-hosted execution and private reports by default; operator-approved online
  acquisition is allowed (see the engine upgrade scope below).
- Task-focused assessment workspace, explicit coverage and reviewable evidence
- Phase-by-phase delivery, each phase independently testable
- Reuse existing engine (JS taint, secrets, attack surface, history, jobs, auth) — don't rewrite

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  UI (webui/vapt/ + webui/help/)                         │
│  Target input → Scan config → Progress → Results tabs   │
└──────────────────────┬──────────────────────────────────┘
                       │ /api/vapt/* (pairing-token auth)
┌──────────────────────▼──────────────────────────────────┐
│  API (api/vapt_routes.py)                               │
│  POST /api/vapt/scan  GET /api/vapt/status  GET /api/vapt/result │
└──────────────────────┬──────────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────────┐
│  Orchestrator (core/vapt_service.py)                    │
│  Phases: recon → vuln_scan → fuzz → js_analysis → report│
└──┬──────────┬──────────┬──────────┬─────────────────────┘
   │          │          │          │
   ▼          ▼          ▼          ▼
recon.py  vuln_scanner  fuzzer.py  analyzer_service.py (existing JS engine)
   │          │          │          │
   └──────────┴──────────┴──────────┘
                       │
              vapt_report.py (consolidated)
                       │
              history.py (existing SQLite) + jobs.py
```

**New modules (all stdlib + requests + bs4 — no new heavy deps):**
- `core/recon.py` — DNS, headers, TLS, ports, tech fingerprint, subdomains (light)
- `core/vuln_scanner.py` — security headers, TLS, CORS, clickjacking, open redirect, reflected XSS, SQLi (error-based), directory listing, cookie flags, server disclosure
- `core/fuzzer.py` — directory bruteforce, parameter discovery, header fuzz, content discovery (bounded wordlists, rate-limited)
- `core/vapt_report.py` — executive summary, technical findings, CVSS-like risk, remediation, HTML/TXT/JSON export
- `core/vapt_service.py` — orchestrates phases, progress callbacks, cancel support
- `api/vapt_routes.py` — REST endpoints, reuses `core/jobs.py` + `core/history.py`

**Existing modules reused unchanged:**
- `core/analyzer_service.py` (JS analysis), `core/scanner.py`, `core/taint.py`, `core/attack_surface.py`
- `core/jobs.py`, `core/history.py`, `core/url_policy.py`, `core/risk_model.py`, `core/reporter.py`
- `api/handlers.py`, `api/auth.py`, `api/http.py`, `api/settings.py`

---

## Phases

### Phase 0 — Plan + UI Shell — ✅ done
- [x] This plan
- [x] `webui/vapt/index.html` — VAPT console (target, scan type, progress, results tabs)
- [x] `webui/help/index.html` — help / methodology / legal / FAQ
- [x] `webui/vapt/app.js` — console logic (scan start, poll, render, export)
- [x] Server routing: `/` → `/vapt/`, `/help/` → help page, keep `/tool/` for JS-only
- [x] `pyproject.toml` data-files for new UI dirs
- [x] Pairing-token field in the console (the API is token-gated; without it
      every local scan 401s)

### Phase 1 — Recon Engine (`core/recon.py`) — ✅ done
- DNS resolution (A/AAAA/CNAME/MX/TXT/NS), reverse DNS
- HTTP headers + server/tech fingerprint (Server, X-Powered-By, cookies, meta)
- TLS inspection (cert expiry, issuer, protocol, cipher, self-signed, weak TLS)
- Open ports (priority list, 7/14/27 by profile, protocol-aware banner grab, service guess)
- Subdomain hint (crt.sh optional, bounded; skip if offline)
- Output: structured dict, findings mapped to severity/confidence

### Phase 2 — Web Vulnerability Scanner (`core/vuln_scanner.py`) — ✅ done
- Security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Cookie flags: Secure, HttpOnly, SameSite
- CORS misconfiguration (Origin reflection, null origin, wildcard + credentials)
- Clickjacking (missing X-Frame-Options / CSP frame-ancestors)
- Open redirect (test `?next=`, `?redirect=`, `?url=` with external payload)
- Reflected XSS (canary payload in query param, check reflection without encoding)
- SQLi error-based (single-quote, boolean diff — safe, non-destructive)
- Directory listing, sensitive files (`.env`, `.git/HEAD`, `robots.txt`, `sitemap.xml`)
- Server disclosure, verbose errors, HTTP method testing (TRACE, PUT, DELETE)
- Each check: severity, confidence, evidence, remediation, OWASP/CWE ref

### Phase 3 — Fuzzer (`core/fuzzer.py`) — ✅ done
- Directory fuzzing: bounded wordlist (~120 entries), status-code filtering, redirect handling, rate limit
- Parameter discovery: common param names, reflection check
- Header fuzz: X-Forwarded-For, Host header injection (safe detection only)
- Content discovery: robots.txt/sitemap parsing → endpoints
- Safety: max requests cap, timeout, cancel-aware, no POST bruteforce by default

### Phase 4 — Consolidated Report (`core/vapt_report.py`) — ✅ done
- Executive summary (risk score 0–100, counts by severity, top risks)
- Technical findings (merged: recon + vuln + fuzz + JS, deduplicated, sorted by severity)
- Risk rating: CVSS-like (severity × confidence × exposure), explainable breakdown
- Remediation per finding (fix + OWASP/CWE + priority)
- Exports: HTML (standalone), TXT, JSON, CSV — reuse `core/reporter.py` patterns
- History integration: save to SQLite, diff vs previous scan

### Phase 5 — API + CLI + History — ✅ done
- `api/vapt_routes.py`: POST `/api/vapt/scan`, GET `/api/vapt/status`, GET `/api/vapt/result`, GET `/api/vapt/report`
- CLI: `python main.py --vapt https://target --profile balanced --output output/`
- History: VAPT scans appear in `/api/history` with `mode=vapt`
- Jobs: reuse `core/jobs.py` weighted progress (recon 20%, vuln 35%, fuzz 25%, js 15%, report 5%)

### Phase 6 — Polish, Tests, Docs — ✅ done
- Tests: `tests/test_recon.py`, `test_vuln_scanner.py`, `test_fuzzer.py`, `test_vapt_report.py`, `test_vapt_api.py`
- Docs: `docs/VAPT.md` (methodology), `docs/RULES.md` update, README refresh
- Help page content finalised, demo report, screenshots for README
- CI: ensure `pytest` passes, `ruff` clean

---

## Scan Types (UI pills)

| Scan Type | Phases Run | Use Case |
|-----------|------------|----------|
| **Quick Recon** | Recon only | Fast surface check, 30s |
| **Combined assessment** | Recon + Vuln + Fuzz; optional JS | Console default; CLI/API `full` compatibility unchanged |
| **Web Vuln Scan** | Recon + Vuln | Web-focused, no fuzz |
| **Fuzz Only** | Recon + Fuzz | Content discovery |
| **JS Analysis** | JS only (existing) | Legacy ScriptSentry mode |

## Profiles

| Profile | Ports | Fuzz Words | Timeout | Max Requests |
|---------|-------|------------|---------|--------------|
| Fast | 10 | 40 | 5s | 200 |
| Balanced | 20 | 120 | 10s | 500 |
| Thorough | 50 | 300 | 15s | 1000 |

## Safety & Legal

- **Authorized testing only** — banner + checkbox in UI, `SECURITY.md` + help page
- SSRF-safe: reuse `core/url_policy.py` (block private/reserved unless `SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1`)
- Rate-limited, non-destructive payloads only (no data exfiltration, no DoS)
- All findings are triage signals, not proof of exploitation

## Resume Framing

**ScriptSentry VAPT** — Local-only Vulnerability Assessment & Penetration Testing Toolkit
- Built recon, web vuln scanning, fuzzing, and JS taint analysis into one orchestrated engine
- 40+ checks mapped to OWASP Top 10 / CWE, CVSS-like risk scoring, executive + technical reporting
- Async job system, SQLite history/diffing, pairing-token local API, clean minimal UI
- Skills: Python, security tooling, web app security, API design, report automation

---

## File Map (new / changed)

```
VAPT_PLAN.md                  (this file)
webui/vapt/index.html         NEW — VAPT console
webui/vapt/app.js             NEW — console logic
webui/help/index.html         NEW — help page
core/recon.py                 NEW — Phase 1
core/vuln_scanner.py          NEW — Phase 2
core/fuzzer.py                NEW — Phase 3
core/vapt_report.py           NEW — Phase 4
core/vapt_service.py          NEW — orchestrator
api/vapt_routes.py            NEW — API
api/handlers.py               EDIT — wire vapt routes
server.py                     EDIT — records the bind host for origin trust
api/auth.py                   EDIT — same-host origin trust for non-loopback binds
api/handlers.py               EDIT — wire VAPT routes, / → VAPT console
main.py                       EDIT — --vapt CLI, --scan-type, --no-private-block
config.py                     EDIT — thorough profile + VAPT scan types
webui/config.js               EDIT — same-origin for any engine-served host
pyproject.toml                EDIT — data-files for vapt/ and help/
README.md                     EDIT — VAPT positioning + resume framing
CHANGELOG.md                  EDIT — VAPT entry (changelog page regenerated)
tests/test_vapt.py            NEW — engine + API contract
tests/test_vapt_ui.py         NEW — UI/markup/link/JS-server contract
tests/ui_smoke/               NEW — Node DOM harness + captured payload
docs/VAPT.md                  NEW — methodology (operator-facing)
```

## Deviations from the original sketch (and why)

| Sketched | Built | Reason |
|---|---|---|
| CVSS-like score per finding | Explainable 0–100 *target* score with a per-severity breakdown | A real CVSS vector needs environment/impact data this tool does not have; a number it cannot justify is worse than a transparent sum. Each finding still carries severity + confidence + CWE/OWASP. |
| Header fuzz / Host-header injection | Dropped | Producing a Host-header or XFF probe that is safe in every deployment is not possible without an out-of-band collector; a half-safe check would be a liability in a portfolio tool. |
| `robots.txt`, `sitemap.xml` as sensitive-file checks | Reclassified as public, and used for *discovery* instead | They are meant to be public; flagging them was the tool's largest false-positive source. They now feed endpoint discovery. |
| GET `/api/vapt/report` | POST `/api/vapt/report?format=` | The console exports the finished payload it already holds, so no server-side state is needed; the route still accepts a `payload` or a bare report. |
| New test files per module | `tests/test_vapt.py` + `tests/test_vapt_ui.py` | One engine/API contract file and one UI/contract file are easier to keep honest than five thin files. |

## Verification (what "done" was checked against)

- [x] `python server.py` → `/` serves the VAPT console, `/help/` serves
      methodology/legal, `/tool/` still serves the JS analyzer
- [x] Full scan against a real local target: progress moves monotonically via
      `/api/vapt/status`, findings + risk score arrive via `/api/vapt/result`,
      and all four exports download via `/api/vapt/report`
- [x] A catch-all SPA does not produce sensitive-file or directory false
      positives, while a genuine `/.env` and `/admin` are still reported
- [x] Cancellation stops the pipeline between phases
- [x] `python -m unittest discover -s tests -p "test_*.py"` — 704 tests, OK
      (30 VAPT engine/API, 12 VAPT UI, incl. a Node-rendered console payload)
- [x] README + help page explain methodology, legal authorization, and resume
      positioning; CHANGELOG entry added

## Known limits (stated, not hidden)

- HTTP-level checks only: no authenticated crawling, no JS-rendered crawling
  beyond the existing engine's runtime evidence, no exploitation.
- Port scan is a bounded TCP connect list (7/14/27 ports, web first), not a full sweep.
- `check_sensitive_files` requires a content signature, so a *custom*-named
  exposed config file will not be flagged; that is the intended trade.
- VAPT history uses the shared SQLite store (`mode=vapt`); per-finding diffing
  is only as good as the fingerprint fields the merged findings carry.


## Engine orchestration upgrade (approved scope)

Local-only is no longer a product constraint: operator-initiated online
binary/template acquisition and future integrations are allowed. This does not
remove target authorization, SSRF/metadata controls or report privacy defaults.

Implemented: native + opt-in nmap/Nuclei adapters, fixed argv, POSIX bounded
processes, cancellation, pinned nmap IP, scoped HTTP proxy, screened Nuclei HTTP
template snapshot/validation, provenance, engine availability/coverage in the
CLI/API/console/exports, and engine evidence archiving. Full implementation and
verification status are in [docs/ENGINES.md](docs/ENGINES.md).

Remaining differentiation (not claimed implemented): authenticated crawling,
measured real-world CVE benchmark, raw/code/headless template worker sandbox,
auth/session-aware workflows, multi-target scope management and checkpoint
resume. The existing evidence archive still does not implement resume state.

Native port counts above refer only to the built-in engine. Optional nmap adds
100/1,000/65,535 TCP port requests by profile, subject to timeouts. Nuclei's
screened HTTP subset is not its complete upstream template library. A successful
scan is not a declaration that a system is secure.


### Evidence/correlation continuation

- Implemented stable observation IDs and conservative same-endpoint/service
  grouping across engines; no severity/confidence/triage upgrades or merging.
- Structured VAPT triage now distinguishes engine, endpoint and matcher; legacy
  location-less identities remain unchanged, with no automatic decision migration.
- Findings and related observations join the evidence archive; offline manifest
  verification checks hashes/sizes and rejects missing/unsafe entries. No
  authenticity/signature guarantee is claimed.
- Nuclei zero-contact success exits now mark partial coverage. Native method
  probes now use the same pinned/paced transport as GET, never bare requests.
- Controlled grouping truth set: 3/3 positive pairs, 0/8 negative pairs linked;
  this is an identity benchmark, not vulnerability accuracy or corroboration.
- Still pending: authenticated crawling/workflows, real Nuclei live verification,
  a broad detection benchmark, worker sandbox and durable checkpoint resume.


### Authenticated native checks continuation

Implemented existing Bearer/Cookie session injection for native HTTP phases,
exact-origin/HTTPS boundaries, protected preflight vs anonymous baseline, end
verification with partial-coverage warning, per-call isolation, secret scrubbing
before evidence/triage identities, CLI owner-only auth file and ephemeral API/UI
configuration. Native method probes are skipped in auth mode. Configuration and
verification scope are documented in `docs/AUTHENTICATED_SCANS.md`.

Controlled fixture: one protected .env exposure found 1/1 with Bearer and 1/1
with Cookie, zero protected exposures found anonymously. Dedicated API/CLI/
archive/history/concurrency/redirect tests are included. These are tiny contracts,
not broad vulnerability detection benchmarks.

Still not implemented: login/SSO/MFA/refresh, auth propagation into JS browser or
worker contexts, authenticated Nuclei transport, per-role/route differential
authorization testing and durable checkpoint resume. These remain explicit gaps;
unsupported combinations fail instead of silently running anonymously.


### Assessment workspace rebuild

Implemented persistent workspace navigation, focused configuration, explicit
engine readiness, responsive evidence guidance, finding search/severity filters,
keyboard tabs/radios and semantic progress. Existing native/external/auth/report
contracts are retained. Pairing is verified before storage; in-flight scans stay
locked until cancellation is acknowledged by the terminal job state.

Design references installed locally with pinned source metadata; no framework,
new runtime dependency or remote font service. See `DESIGN.md`. Browser fixture
checks cover 320/390/768/1024/1512px with no document overflow, escaped payloads,
filters, triage, export and cancellation. Native Python suite now includes 911 tests
(14 skips); real Nuclei execution remains blocked locally by release-asset TLS,
and its workflow has not been run on this branch. Do not mark that gap complete.


### Assessment-first hierarchy

The overview now leads with one assessment workflow. JS stays as an opt-in
console module and a focused Tools entry; its engine, API/CLI `js` option and
legacy `full` behavior are preserved. Console label: Combined assessment. The
standalone tool's editor, action hierarchy, configuration, result tabs and
findings share a more focused responsive treatment. Authenticated JS remains an
explicitly unsupported combination, not an anonymous fallback.


### Evidence review and Beta JS status

Implemented the shared evidence inspector, assessment Evidence workbench,
engine/phase/excerpt filters, pagination and explicit missing/redacted/clipped
states. Partial engine/auth coverage and host-local archive failures remain visible;
triage is synchronized but never treated as new evidence. JS is visibly Beta.
See `docs/PRODUCT_PRIORITIES.md` for prioritized **unimplemented** additions:
scope policy, secure versioned artifacts, accuracy fixtures, retesting, analyst
handoff, role/route coverage, API intake, CI gates and durable recovery.
