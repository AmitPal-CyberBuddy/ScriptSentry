# VAPT methodology

ScriptSentry's VAPT mode is a **local, non-destructive assessment toolkit**. This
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

## 2. Phases

### Phase 1 — Reconnaissance (`core/recon.py`)

| Check | What it establishes | Typical finding ids |
|---|---|---|
| DNS resolution + reverse lookup | Which addresses the name actually resolves to | `dns_failure`, `private_ip_exposed` |
| HTTP fingerprint | Status, final URL after redirects, response headers | `http_unreachable`, `server_disclosure`, `powered_by_disclosure` |
| Technology markers | Server/framework hints in headers and body | (recorded in `recon.http.tech`) |
| TLS inspection | Certificate subject/issuer/expiry, negotiated protocol, cipher | `tls_failure`, `cert_expiring`, `weak_tls` |
| Bounded port scan | Open TCP services from a fixed list (10/20/50 by profile) | `open_port` |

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

- **Deduplication** keyed on id + title + evidence, keeping the higher severity.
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
  site on :8080 — but a service on an unusual port will not be found. Use a
  dedicated port scanner for full-range coverage.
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
| Every redirect hop re-validated + DNS pinned | `core/url_policy.safe_get`; VAPT phases reach the network only through it |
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

The digests matter for hand-off: they let a second party confirm the evidence
files are the ones the scan produced and have not been edited since.

**Scope decision — this is an audit artifact, not a resume mechanism.** The
phases are individually bounded by the profile caps and finish in seconds, so a
checkpoint that could restart mid-scan would require every phase to become
incremental and idempotent: real complexity and new failure modes for a benefit
nobody can observe at this scan duration. What an interrupted scan actually
needs is to be *diagnosable* — which phase died, and what the completed phases
found — so the manifest records a `failed` entry with the error rather than
pretending a partial run was complete. If scan durations grow by an order of
magnitude, that trade-off should be revisited.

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
