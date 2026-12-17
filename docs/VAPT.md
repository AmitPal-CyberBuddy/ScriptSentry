# VAPT methodology

ScriptSentry's VAPT mode is an **active assessment toolkit** with optional
nmap/Nuclei orchestration. Checks are not guaranteed harmless: agree scope and
scan windows before use. [External engine setup and limits](ENGINES.md). This
document explains what each phase does, what the output means, and what the tool
deliberately refuses to do. It is the written half of the deliverable a VAPT
engagement expects; the console and the reports are the other half.

> ⚖️ **Authorized testing only.** Only test systems you own or have explicit
> written permission to test. The tool records an authorization acknowledgement
> in the UI, but the responsibility is yours. Unauthorized scanning can violate
> computer-misuse law in most jurisdictions and the target's terms of service.

## 1. Engagement flow

1. **Scope** the target(s), the window, and the exclusions in writing.
2. **Baseline** the current state: run a `recon` scan and save the report.
3. **Assess**: run `full` (or `vuln` / `fuzz` as the engagement requires).
4. **Triage**: open each finding, read the evidence, decide
   Confirmed / False positive / Informational. Never report an unverified guess.
5. **Re-test** after remediation and diff against the baseline.
6. **Report** with the executive summary for the client and the technical
   findings for the engineers.

## Authenticated native mode

Native recon/vuln/fuzz HTTP requests can use an existing bearer token or cookie,
scoped to one exact origin. Preflight verifies a protected endpoint/marker
against an anonymous baseline; an end check marks expired/unverified coverage
partial. No conclusion about every route or role is inferred. Authenticated
JS/Nuclei combinations are rejected, and TRACE/PUT/DELETE probes are skipped.
[Configuration, credential handling and controlled measurements](AUTHENTICATED_SCANS.md).

## 2. Phases

### Phase 1 — Reconnaissance (`core/recon.py`)

| Check | What it establishes | Typical finding ids |
|---|---|---|
| DNS resolution + reverse lookup | Which addresses the name actually resolves to | `dns_failure`, `private_ip_exposed` |
| HTTP fingerprint | Status, final URL after redirects, response headers | `http_unreachable`, `server_disclosure`, `powered_by_disclosure` |
| Technology markers | Server/framework hints in headers and body | (recorded in `recon.http.tech`) |
| TLS inspection | Certificate subject/issuer/expiry, negotiated protocol, cipher | `tls_failure`, `cert_expiring`, `weak_tls` |
| Bounded port scan | Open TCP services from a fixed list (7/14/27 by profile, native) | `open_port` |

The port scan is a **connect scan over a short, fixed list** — it is not a full
65 535-port sweep, and it is intentionally slow enough (per-connection timeout,
cancellable loop) not to look like a flood.

### Phase 2 — Web vulnerability checks (`core/vuln_scanner.py`)

| Check | Method | Finding ids |
|---|---|---|
| Security headers | Read the response headers | `missing_csp`, `missing_hsts`, `clickjacking`, `missing_x_content_type_options`, `missing_referrer_policy`, `missing_permissions_policy` |
| Cookie flags | Inspect `Set-Cookie` | `cookie_secure`, `cookie_httponly`, `cookie_samesite` |
| CORS | Send `Origin` probes, compare `Access-Control-Allow-*` | `cors_wildcard`, `cors_reflected`, `cors_null_origin` |
| Open redirect | Canary host in common redirect parameters, follow `Location` | `open_redirect` |
| Reflected XSS | Unique canary in query parameters, check for unencoded reflection | `reflected_xss` |
| Error-based SQLi | Quote/parenthesis probes, match database error signatures | `sqli_error` |
| Exposed files | Request known config paths, **require a content signature** | `sensitive_file` |
| HTTP methods | `TRACE` / `PUT` / `DELETE` | `http_method` |

**Only reflection or signature evidence produces a finding.** A parameter that
merely exists is recorded as attack surface, not as a vulnerability. A 200
response is never enough on its own: catch-all SPAs answer 200 for every path, so
file probes must match content that the real file always contains (and rejected
probes are listed under `soft_404_rejected` in the report detail).

### Phase 3 — Content discovery (`core/fuzzer.py`)

- **Directory fuzzing** against a bounded wordlist, with a two-probe soft-404
  baseline. A response is a hit only if it differs meaningfully from the
  catch-all page (normalised comparison, strict for short pages).
- **Parameter discovery**: common parameter names, compared against a baseline
  response, to map input surface.
- **robots.txt / sitemap.xml**: parsed for *discovery*, never reported as an
  exposure — these files are meant to be public.

Caps by profile: 200 / 500 / 1000 requests, with a cancel check before every
request.

### Pacing a scan you do not want to disturb

Unpaced by default. When the target is production, say so:

```bash
python main.py --vapt https://client.example --rps 2      # ≤2 requests/second/host
python main.py --vapt https://client.example --delay-ms 500   # ≥500ms between
```

In the console, the **Rate limit — requests/sec** field does the same thing per
scan. `--delay-ms` wins over `--rps` if both are set; `SCRIPTSENTRY_RPS` and
`SCRIPTSENTRY_CRAWL_DELAY_MS` are the environment equivalents.

The limit is enforced in `core.url_policy.politeness_wait`, which sits inside
`safe_get` — the single choke point for every request in every phase — so it is
not specific to fuzzing. It is **per host**, and it is *honest*: `--rps 10`
measured 0.100s between requests at the target, not "roughly ten a second".
The resolved limit is recorded in the report under `pacing`, so a hand-off can
state how hard the target was hit.

Two details worth knowing:

- A typo like `--rps 999999` is clamped to a floor interval rather than
  becoming a flood. An "unlimited" setting you asked to be limited is worse
  than no setting.
- The first request to a host is never delayed, and the limit is scoped to the
  scan's own thread — two concurrent jobs keep their own pacing.

### Phase 4 — Consolidated report (`core/vapt_report.py`)

- **Deduplication** keyed on engine + rule + explicit location + title + evidence
  prefix, keeping the higher severity. Cross-engine observations remain separate.
- **Risk score (0–100)** is a transparent sum with diminishing returns per
  severity (first critical 25, additional criticals 12, …), capped at 100, with
  a per-severity breakdown printed in every report. It is a *triage aid*, not a
  CVSS vector — CVSS needs environmental and impact data this tool does not
  collect, and inventing one would be dishonest.
- **Executive summary**: target, verdict, counts, top three risks, and the
  standing caveat that findings are triage signals.
- **Exports**: HTML (self-contained), TXT, JSON, CSV. The CSV neutralises
  spreadsheet-formula injection; the HTML escapes every finding field.
- **History**: each completed scan is written to the shared SQLite store with
  `mode=vapt`, so it appears in the dashboard's history and diffing views.

## 3. Severity and confidence

| Severity | Meaning |
|---|---|
| Critical | Direct, low-effort path to compromise if confirmed |
| High | Serious weakness with a plausible exploitation path |
| Medium | Weakens the security posture or needs chaining |
| Low | Hardening gap or information exposure |
| Info | Observation, inventory, or context — not a weakness |

**Confidence** is separate: how certain the *evidence* is. High-confidence
evidence can still be a non-issue in context; low-confidence evidence is a lead,
not a finding. Verify before you report.

## 4. What the tool does not do

- No exploitation, no payload delivery beyond non-destructive probes.
- No credential brute force, no password spraying, no session hijacking.
- No denial-of-service, no high-rate flooding; every loop is bounded and paced.
- No data exfiltration or exfil payloads.
- No authenticated crawling or business-logic testing — those need a human with
  the engagement's credentials and context.
- No cloud calls: the engine listens on loopback by default and the UI talks to
  the local engine only.

### Measured accuracy

Claims like "it finds the vulnerabilities" are untestable, so the detectors are
scored against targets whose ground truth is constructed in
`tests/test_vapt_accuracy.py`:

| Target | Planted flaws | Result |
|---|---|---|
| **Vulnerable** (missing CSP/XFO/nosniff/Referrer/Permissions, CORS `*`, cookie without HttpOnly, exposed `/.env`, exposed autoindex `/backup`) | 9 | **9/9 found — 100% recall** |
| **Hardened** (all 9 fixed) | 0 | **0 vulnerability findings — 0 false positives** |
| **Catch-all** (200 for every path) | 0 | **0 findings** — content signatures reject the trap |
| **Vulnerable, scanned twice** | — | **identical finding set and risk score** |

Directory autoindex is scored as a planted flaw because it is enumerable
content, not merely a path that exists: the check requires an actual
`<title>Index of /…</title>` body, so a page that mentions the phrase in prose
does not match.

Host-level observations (`open_port`, `server_disclosure`) are reported for the
*correct* reason: a scan of `127.0.0.1` truthfully sees the machine's sshd and
rpcbind listening. They are excluded from the precision count because they are
facts about the host, not defects in the application under test — but they are
still reported, because suppressing them would hide real exposure.

These are regression tests, not a one-off measurement: breaking a detector
(disabling the CSP check) fails the recall test, and removing the content
signature from the file-exposure check fails the precision test. Accuracy that
is not tested drifts.

What this does *not* measure: detection of logic flaws, authentication bypass,
or anything requiring state. The suite scores presence-of-misconfiguration
checks, which is what the tool claims to do.

### Known limits (read before quoting a result)

- **Single host per scan.** A bare IP or a URL, not a CIDR. Expanding a /24
  would mean 254 hosts x ports x fuzz words; that is a liability on any shared
  network, so it is deliberately not implemented rather than merely missing.
- **Signature-driven, not stateful.** The checks look for absent headers,
  permissive CORS, exposed files and similar. Nothing walks an authenticated
  workflow, so a vulnerability that only appears after login will be missed.
- **`verify=False` throughout.** Weak-TLS hosts must be scannable, which means
  the TLS phase can report "self-signed" but cannot distinguish it from an
  intercepted connection. Do not run a scan over an untrusted network and treat
  the transport as trustworthy.
- **Catch-all responses are rejected on purpose.** A target answering 200 to
  everything yields no exposure findings — by design, since the alternative is
  a report full of false positives.
- **The `frame-ancestors` CSP console warning is expected.** It cannot be
  honoured from a `<meta>` tag; the real control is the `X-Frame-Options` header
  the server already sends.
- **Pacing is per process and per host.** Two concurrent scans against the same
  host each honour their own limit; the aggregate is the sum.
- **The port scan covers a priority list, not the full 65,535.** `fast` probes
  7 ports, `balanced` 14, `thorough` 27. Every profile covers the common
  web/app ports (80, 443, 8000, 8080, 8443) — a scan must be able to see a
  site on :8080 — but a service on an unusual port will not be found. Use
  the optional nmap engine for full-range coverage (subject to its time budget;
  see [engine limits](ENGINES.md)).
- **Banners are grabbed, not verified.** A banner that says `OpenSSH_9.2p1`
  means that string came back on that socket. It is not a version-accuracy
  claim and no CVE is matched against it.
- **DNS record lookups use the public resolvers** (8.8.8.8 / 1.1.1.1 / 9.9.9.9)
  for MX/TXT/NS/CNAME, while A/AAAA use the system resolver. On a split-horizon
  network the two can legitimately disagree; the report marks a record type as
  `unavailable` rather than empty when no resolver answers.
- **Port and TLS checks refuse private, loopback, link-local and reserved
  destinations** unless `SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1` is set. This is
  the same boundary the HTTP checks have always enforced — raw sockets do not
  go around it. Scanning `127.0.0.1` requires the override.

## 5. Safety controls in the code

| Control | Location |
|---|---|
| Authorization acknowledgement required before a scan | `webui/vapt/index.html` (`#auth-check`) |
| Private/reserved targets blocked by default (SSRF) | `core/url_policy.py`, all HTTP helpers |
| Native HTTP redirects re-validated + DNS pinned | `core/url_policy.safe_get` |
| Native socket destination pinned | `core/recon._pinned_socket_host` |
| External engine scope and process controls | `core/engine_scope.py`, `core/engine_process.py`; see [limits](ENGINES.md) |
| Cross-host redirects never attributed to the target | `_attribution_error` in `core/vuln_scanner.py` |
| Explicit opt-in for lab targets | `--no-private-block`, `SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1` |
| Per-scan request caps | `config.py` profiles, `core/fuzzer.py` |
| Cancellation | `core/jobs.py` cancel event checked between and inside phases |
| Pairing token + origin trust | `api/auth.py` |
| Local-only default bind | `server.py` (`127.0.0.1`) |

### Keeping the evidence

A report states conclusions. Checking one by hand normally means re-fetching
the target — by which time it may have changed — or trusting the tool. The
evidence archive keeps what each phase actually saw:

```bash
python main.py --vapt https://client.example --evidence        # → <output>/evidence/
python main.py --vapt https://client.example --evidence ./case-42
```

In the console, tick **Keep raw evidence for review**. Off by default: a scan
that writes nothing is the right default for a tool you point at arbitrary
targets.

Each phase that ran gets one JSON file (`recon.json`, `vuln.json`, `fuzz.json`)
holding its structured detail — response headers, TLS record, port banners,
soft-404 rejections, fuzz hits — plus a `manifest.json` with the target, the
profile, per-phase byte counts and **SHA-256 digests**, and the finding count
per phase. The report carries an `evidence` block pointing at the directory.

The archive also includes `engines.json` when engines ran, `findings.json` for
non-empty findings, and `related_observations.json` when cross-engine groups
exist. Each finding carries a stable content-derived `evidence_id`, linking the
report to its archived observation. The ID is not a signature or proof the
observation is true.

Verify an archive **offline**, without re-scanning the target:

```bash
python -m core.vapt_evidence ./case-42
```

Exit 0 means the listed files match the manifest byte counts and SHA-256s;
exit 1 means verification failed. Changed/missing files, symlinks, duplicate
entries and traversal filenames are refused. A malicious party who changes both
the evidence and manifest can recompute hashes: this is integrity checking,
**not authenticated provenance or a cryptographic signature**. Keep a trusted
copy of the manifest (or sign it outside ScriptSentry) for chain-of-custody use.

**Scope decision — this is an audit artifact, not a resume mechanism.** Evidence
is collected after completion, so a process killed mid-scan has no guaranteed
archive. `EvidenceWriter.fail()` can record a known failure if explicitly
called, but the orchestrator does not checkpoint individual phases. External
scans can now take minutes; durable incremental resume is still future work.

### Related observations, not automatic confirmation

Findings with the **same explicit HTTP endpoint or TCP service** observed by
multiple engines get a `correlation_id` and a `related_observations` entry.
Locations preserve path case, query order, query values and percent encoding;
only hostname spelling/default ports and IP spelling are normalized. No DNS
lookup equates a hostname to an IP, and matching CWE IDs or prose alone does
not relate findings. Native sensitive-file findings now carry their probed URL;
native port findings carry the pinned TCP address.

This is navigation, **not vulnerability equivalence**: two checks at one URL can
refer to completely different problems. Findings, severities, risk contributions,
confidence and analyst triage stay separate. Legacy records without explicit
locations are not guessed into groups. Triage identities for structured
locations include engine, endpoint, rule/title and matcher; an approval for one
URL must not confirm a different URL. Old location-less fingerprints remain
unchanged; old approvals are not automatically transferred to new scoped IDs.

The controlled grouping truth set in `tests/test_vapt_correlation.py` has **3/3
positive pairs linked and 0/8 negative pairs linked**. This measures endpoint
identity grouping only, **not CVE recall, independent corroboration or broad
vulnerability false-positive rates**.

Evidence never fails a scan. A full disk, an unwritable path or an
unserialisable value is recorded in the manifest and reported on stderr; the
findings are still written.

### Automated signals vs. verified findings

Every finding carries a **triage state**: `open`, `needs review`, `confirmed`,
`false positive`, or `informational`. The report footer has always said
"findings are triage signals — verify before acting"; that sentence is only
honest if the report can record *which* signal you verified.

- A scan starts each finding at `open` (high confidence) or `needs review`
  (medium/low). Nothing is ever auto-`confirmed`.
- Change a state in the console, or `POST /api/triage`, and the decision is
  stored server-side in the history database, keyed by the engine fingerprint.
- The decision follows the finding across re-scans: same vulnerability, same
  fingerprint, decision intact.
- `triage_status` and `triage_note` appear in TXT, HTML, CSV and JSON exports,
  so a hand-off shows what is machine-found and what a human checked.

Triage does not change the risk score. The score describes the *target*; triage
describes *your confidence in each finding*. Keeping them separate is what stops
a dismissed finding from quietly lowering the headline number.

### Why the redirect rule matters

Checking the URL you were given is not enough. A target that answers
`302 Location: http://169.254.169.254/` (or `127.0.0.1`, or any other private
host) would otherwise walk the scanner out of scope *after* the check passed,
and the report would then describe a host nobody authorized.

Every VAPT request therefore goes through `core.url_policy.safe_get`, which
re-validates each hop and pins the resolved IP. Two layers:

1. **Default config** — every private/reserved destination is refused, the
   target's own private addressing included.
2. **Lab mode** (`SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1`) — destination checks
   are relaxed so you can scan your own network, but a redirect that *changes
   host* is still refused for attribution: the scanner returns an error
   instead of a finding, so evidence is never filed against the wrong asset.
3. **Never relaxed: cloud metadata.** `169.254.169.254` (AWS/GCP/Azure,
   OpenStack), `169.254.170.2` (ECS task metadata), `100.100.100.200`
   (Alibaba) and `fd00:ec2::254` are refused in *both* modes, for HTTP and for
   the port/TLS sockets. Reaching an application is authorized; reading the
   platform's IAM credentials underneath it is not, and a lab flag must not
   be able to widen that. Before this carve-out existed, setting the override
   and scanning the metadata address returned the host's Firecracker API
   banner — the one workflow meant to be safe in lab mode was the
   credential-exposure one.

This was a real bug, not a hypothetical: the VAPT scanners originally validated
the first URL and then called `requests.get(..., allow_redirects=True)`. Four
checks followed a redirect into link-local space. `tests/test_vapt_ssrf_boundary.py`
pins the behaviour and fails if the boundary is bypassed again.

## 6. Reading a report

1. Start with the **executive summary** — verdict, counts, top risks.
2. For each finding: **id → evidence → why it matters → fix**.
3. Sort by severity, then by confidence; a High/Medium-confidence item is a
   conversation, not a confirmed vulnerability.
4. Check the **risk breakdown** to see what drove the score; a single Critical
   dominates by design.
5. Keep the exported report with the engagement record; re-run after fixes and
   compare against it.

## 7. Using this as portfolio evidence

The tool is structured so each claim on a CV can be pointed at code:

- *Reconnaissance and enumeration* → `core/recon.py` (DNS, TLS, ports).
- *Web application security testing* → `core/vuln_scanner.py` with CWE/OWASP per
  finding.
- *Bounded fuzzing / content discovery* → `core/fuzzer.py` and the profile caps.
- *Reporting and risk communication* → `core/vapt_report.py` (executive summary,
  explainable score, four export formats).
- *Secure engineering* → `core/url_policy.py`, pairing token, origin trust,
  CSP-safe UI, CSV/HTML output encoding, and the tests that pin each of them.
- *Test discipline* → `tests/test_vapt.py`, `tests/test_vapt_ui.py`,
  `tests/ui_smoke/` (a DOM harness that renders a captured payload through the
  real console code).

See the "Portfolio framing" section of the README for the matching résumé lines.


## Assessment workspace and UI verification

The console uses a persistent navigation rail on desktop and a collapsible menu
on mobile. Configure the target, modules, profile, engine selection and optional
native authentication; acknowledge written authorization, then **Run assessment**.
Engine readiness is fetched from the paired service, not inferred from an empty
report. Cancellation remains pending until the job reports a terminal state.

After completion, search or filter findings by severity within the result tabs.
The overview is a top-12 severity-sorted subset; phase tabs contain their full
finding lists. Filter counts refer to finding cards in the active tab, not raw
recon data or the entire scan. Exports always contain the unfiltered report.
Severity and target risk scores are triage aids, not exploit confirmation.

`DESIGN.md` records the UI direction and project-local reference skill sources.
The UI remains vanilla HTML/CSS/JS with no new production dependency; fonts are
self-hosted and their OFL licenses ship in the wheel.

### Reproduce the optional browser contract

The standard test suite includes markup/API gates and a zero-dependency Node
rendering harness. For actual Chromium interaction/layout checks, use a disposable
development environment (Playwright is not a production requirement):

```sh
python -m pip install playwright
python -m playwright install --with-deps chromium
python tests/ui_smoke/vapt_browser_smoke.py
python tests/ui_smoke/site_browser_smoke.py
```

Set `SCRIPTSENTRY_BROWSER_EXECUTABLE` to use an existing compatible Chromium.
Optionally set `SCRIPTSENTRY_AXE_SCRIPT` to a local `axe.min.js` for WCAG
2 A/AA and 2.1 AA automated checks of the result view. No runtime CSP relaxation
is needed. The script serves static files on loopback and intercepts all API
responses: these are **UI fixtures, not real vulnerability scan measurements**.
It tests 320/390/768/1024/1512px setup/results overflow, rejected and accepted
pairing, authorization, keyboard navigation, search/severity filtering, escaped
hostile text, triage, report download, cancellation and offline health.
Screenshots are written under ignored `.cache/ui-review/`.

The console/results/scanning screenshots in `docs/screenshots/` show this fixture
workflow; the help and analyzer screenshots show the shared site-wide design. Automated
accessibility checks and desktop browser emulation do not replace screen-reader
or real-device testing.


The shared site contract additionally visits overview, JS analyzer, help, rules,
changelog and assessments; exercises Paste/Upload/URL input modes, all five
analyzer result views via the generated demo, setup/storage, the mobile menu,
404 recovery and root redirect. `tools/site_shell.py --check` and
`tests/test_site_design.py` prevent route-specific design drift. Regenerate
resource pages after changing the shared header source:

```sh
python tools/site_shell.py
python tools/build_changelog.py
python tools/build_rules_page.py
```


### JavaScript as a supporting assessment module

The console labels `full` as **Combined assessment** and initially selects recon,
web checks and content discovery. JavaScript analysis is an explicit, unchecked
module. Add it for client-side endpoints, secret candidates or source-to-sink
analysis; findings retain phase and engine provenance in the consolidated report.
For focused snippet/bundle/URL investigations use **Tools → JavaScript analyzer**,
not a separate JS-only assessment preset. The backend still supports `js` and the
existing CLI/API `full` default (including JS) for compatibility; only the
console's explicit module selection changes. Changing console presets resets
the modules to that preset's defaults, including JS off.

Authenticated JavaScript analysis is unsupported. Supplied assessment credentials
are not forwarded to the standalone tool or to JS workers. Incompatible
assessment combinations fail explicitly rather than running anonymously.


### Evidence review behavior

JavaScript analysis is **Beta** on both UI entry points. Manually verify its
output; authenticated JavaScript execution is still unsupported.

The assessment Evidence tab separates collection context from individual
observations. Search title, location, excerpt, ID, severity or triage state;
combine engine, phase and excerpt-state filters. Up to 25 records render per
page, with no silent dropping of subsequent matches. The ordinary finding
search/severity toolbar is hidden on this tab; evidence filters are independent.
Empty results mean no supplied observations or no matches, not exhaustive safety.

Each expandable record shows engine, method/phase, confidence, location, source
line/derivation if supplied, observation ID and report timestamp. The timestamp
is **not** presented as capture time. Source/sink/path and all supplied limitations
are available in the inspector. Static JS flows do not prove runtime execution;
the runtime view labels its visit and list bounds. Related observations remain
separate and do not automatically corroborate one another.

Excerpts are escaped plain text; no target HTML, images, clickable target URLs
or automatic replay is rendered. Strings, arrays and objects are supported.
Missing excerpts have no copy action; `[REDACTED]` markers trigger a caveat, not
a claim of exhaustive redaction. Excerpt display/copy is bounded to 20,000
characters. Metadata and long ancillary fields are also bounded for display.
The supplied JSON export may contain more, but cannot recover uncaptured bytes.
Clipboard-denied/unavailable states advise manual selection. Review sensitive
data before copying or sharing any report.

Triage is separate from scanner confidence. Successful decisions synchronize
across overview, phase and evidence records and the in-memory export payload;
a rejected update restores the prior value. Missing fingerprints disable
persistence rather than inventing a saved decision.

Archive state is taken from report metadata, not from a browser filesystem check.
Incomplete writes and failed phases are visible; legacy reports with no archive
metadata are labelled unknown/unavailable. Paths are engine-local, never download
links. The summary retains manifest write state/error/time so a manifest failure
cannot masquerade as success. Run `python -m core.vapt_evidence DIR` on the engine
to check retained hashes; that is integrity checking, **not authenticity**.
Archives are collected after completion; failed/canceled jobs may return no report
and cannot be recovered or resumed via this UI.

Browser contracts additionally cover missing/structured/hostile/redacted/clipped
excerpts, engine filters, pagination, empty reports, triage rejection/synchronization,
clipboard denial and expanded responsive/axe review. These fixtures never contact
a public target. Future capabilities are tracked in
[Product priorities](PRODUCT_PRIORITIES.md); artifact downloads, lossless traffic
capture, retest diffs and role-wide authentication coverage are not implied.


### Studio workflow

Scan presets are selectable cards; modules remain explicitly configurable.
Optional engines, authentication, pacing and archive collection live under
**Fine-tune your assessment**. The live plan reflects only current selections,
not estimated duration or verified execution. Successful pairing collapses the
token input; **Manage pairing** reopens it. Pairing and current engine reachability
are separate states.

Completed reports automatically enter full-width review mode. **Edit
configuration** returns to setup; **Back to results** returns without discarding
the report. Starting another scan hides the prior report as before. Changes made
while a scan runs apply to the next run, never to the submitted job.

Use **Ctrl+K** (Command+K on macOS) or Quick switch to search local workspace pages.
Arrow keys and Enter navigate; Escape closes and restores focus. No scan content
or credentials are sent through this control. All full routes, dialogs, the Beta
JS analyzer and portable report screens share the studio palette. Animations are
short, non-looping and disabled by reduced-motion preference.


Missing evidence metadata is summarized in **Unavailable report metadata**;
expand it to see exactly which values the report omitted. The JS editor starts
empty, and sample code requires an explicit click. Pairing is shared with the
analyzer only for the same engine origin and checked before claiming readiness.
Development previews should use a separate `SCRIPTSENTRY_STATE_DIR` from tests
and regular local scans; this changes the preview store without deleting records.


The **Before you run** sidebar replaces the static plan card. Its three-step
meter means target entered, coverage selected, permission acknowledged—not a
successful scan or validated target. Coverage chips toggle real module controls;
shortcuts open/focus settings. The next-action button guides missing setup and
then invokes the same assessment submission handler. Authorization must still
be explicitly acknowledged by you. Access/archive details are collapsed until
needed; unsupported authenticated JS/Nuclei combinations point back to settings.
