# 🛡️ ScriptSentry

[![CI](https://github.com/AmitPal-CyberBuddy/ScriptSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/AmitPal-CyberBuddy/ScriptSentry/actions/workflows/ci.yml)

**Assess the surface. Follow the evidence.**

ScriptSentry is an **evidence-first security assessment workspace**. Combine
reconnaissance, targeted web checks and content discovery, with optional
JavaScript analysis for client-side endpoints, secret candidates and data flows.
Review actual engine coverage and evidence before recording analyst triage or
exporting a report. Automated findings are signals, not proof of exploitation.

Analysis runs on your machine or your deployed scanner host. No accounts or
API keys are required for core analysis. Optional nmap/Nuclei engines extend
coverage; binary/template installation and updates can use the internet.
See [engine setup, scope controls and limits](docs/ENGINES.md).

> ⚖️ **Authorized testing only.** Only scan applications and systems you own or
> have explicit written permission to test. You are responsible for complying
> with all applicable laws and the target's terms of service. ScriptSentry
> produces triage signals, not proof of exploitation — verify every finding and
> never use the tool to access systems without authorization.

---

## Optional nmap + Nuclei orchestration

Native checks remain the default. Add real engines explicitly:

```bash
python main.py --vapt https://your-authorized-host.example \
  --engines native,nmap,nuclei --profile balanced --rps 5 --evidence
```

Install the binaries separately and `pip install '.[engines]'` for Nuclei YAML
screening. nmap adds TCP service/version inventory (top 100/1,000/full range by
profile); Nuclei adds a screened structured-HTTP template subset. Reports and
the console show engine provenance, exclusions and incomplete coverage. These
are **not all nmap/Nuclei features**, nor proof of exploitability.
[Setup, validation status and known limits →](docs/ENGINES.md)

Reports retain per-engine findings with stable evidence IDs and related-endpoint
links (not automatic confirmation). Evidence archives can be checked offline:
`python -m core.vapt_evidence reports/assessment/evidence`.


## Authenticated native checks

Use an existing test-account bearer token or cookie through an owner-only
configuration file—not a command-line secret:

```sh
python main.py --vapt https://your-authorized-host.example --scan-type vuln \
  --auth-file .secrets/vapt-auth.json --rps 2 --evidence
```

A protected endpoint/marker must distinguish anonymous from authenticated
responses before assessment probes start; verification repeats at scan end.
Credentials are exact-origin scoped and configured secret echoes are scrubbed
before reports/history/evidence are built. This is not a guarantee of redacting
arbitrarily transformed or unknown application secrets.

Authenticated JS/Nuclei are not supported yet and are rejected; native
TRACE/PUT/DELETE probes are excluded. No login, MFA, refresh or per-role access
control testing is claimed. [Setup and precise limits →](docs/AUTHENTICATED_SCANS.md)

## One assessment workflow, focused supporting tools

| Surface | What it does | Where |
|---|---|---|
| **Assessments** (default) | Combined recon, web checks and content discovery; add JavaScript analysis when needed. One report with coverage, evidence, triage and HTML/TXT/JSON/CSV export | `/` or `/vapt/` |
| **Tools → JavaScript analyzer (Beta)** | Focused client-side investigations: snippets, uploaded bundles or URL analysis. A supporting tool, not a separate assessment product | `/tool/` |

The console calls its main preset **Combined assessment**, with JavaScript
analysis **off by default** and available under Modules. The standalone JS preset
is removed from the assessment picker; the focused tool remains under Tools.
For compatibility, CLI/API values `full` and `js` and their existing defaults are
unchanged: CLI/API `full` still includes JS unless modules are explicitly supplied.
Authenticated JS analysis remains unsupported and is rejected.

Methodology, scan types, remediation guidance, and the authorization rules
are documented in **[Help & methodology](/help/)** (source:
[`webui/help/index.html`](webui/help/index.html)). The build plan lives in
[`VAPT_PLAN.md`](VAPT_PLAN.md).

#### Assessment studio

Configure scans with descriptive preset cards and a live plan, then switch to a
full-width review workspace when results arrive. Advanced engine/auth/pacing
settings stay one disclosure away. Use **Ctrl/⌘K** for the local page switcher.
The shared midnight/mint interface includes keyboard focus, responsive controls
and reduced-motion support across assessments, the Beta JS tool and resources.

### Evidence review

Assessment results include a dedicated **Evidence** tab: collection coverage,
authentication caveats, server-side archive status, searchable observations and
engine/phase/excerpt-state filters. Records are paginated in groups of 25.
Expandable inspectors also appear in assessment findings and Beta JS findings,
security observations and data flows. Missing excerpts, redaction markers and
clipped displays are explicit; copy uses displayed text only.

Archives are **host-local phase JSON**, not browser downloads or guaranteed full
request/response captures. A supplied excerpt is not exploit proof; related
observations are not independent confirmation, and hashes do not prove authenticity.
See [evidence behavior](docs/VAPT.md#evidence-review-behavior) and
[recommended next capabilities](docs/PRODUCT_PRIORITIES.md).

## What it looks like

| Console | Mid-scan |
|---|---|
| ![VAPT console](docs/screenshots/vapt-console.png) | ![Scan in progress](docs/screenshots/vapt-scanning.png) |

| Consolidated report | Findings by severity |
|---|---|
| ![Report summary](docs/screenshots/vapt-results.png) | ![Vulnerability findings](docs/screenshots/vapt-findings.png) |

These are Chromium captures of the real UI using intercepted API fixtures,
not measurements from a real target. See the [browser contract](docs/VAPT.md#assessment-workspace-and-ui-verification)
for reproduction and the [design notes](DESIGN.md) for the site-wide workspace
(assessments, analyzer, overview, help, rules, changelog and dialogs).
More in [`docs/screenshots/`](docs/screenshots/).

### VAPT scan types

| Scan type | Phases | Use it when |
|---|---|---|
| `full` | recon + vuln + fuzz + JS | A complete assessment is expected |
| `recon` | DNS, headers, tech fingerprint, TLS, ports | First contact with a target; scope discovery |
| `vuln` | recon + web vulnerability checks | You know the target and want the flaw list |
| `fuzz` | recon + directory/parameter discovery | Looking for forgotten endpoints and hidden params |
| `js` | JS engine only | The legacy ScriptSentry workflow |

Profiles bound the work: `fast` (10 ports, small wordlist, 200 requests),
`balanced` (20 / medium / 500), `thorough` (50 / medium / 1000). Every request
is rate-limited and cancellable; nothing is ever exploited. See
[`docs/VAPT.md`](docs/VAPT.md) for the full methodology and
[`docs/RULES.md`](docs/RULES.md) for rule-level detail.

## What it finds

- 🔐 **Secrets & credentials** — JWTs, API keys, auth headers, crypto keys/IVs
- 🕳️ **Real DOM-XSS & open-redirect flows** — source→sink taint analysis
  (`location`/`postMessage`/storage/cookies/forms → `innerHTML`/`eval`/redirect)
- 🚚 **Data exfiltration** — sensitive reads correlated with external/third-party
  destinations
- 🌐 **Attack surface** — endpoints, HTTP methods, WebSockets, SSE, GraphQL,
  params, headers, body fields, internal/hidden routes
- 📦 **Dependencies & tech stack** — frameworks and libraries, including
  framework-specific risky APIs (React `dangerouslySetInnerHTML`, Angular
  `bypassSecurityTrust*`, Vue `v-html`, jQuery sinks)
- 💾 **Client storage & crypto use** — localStorage/sessionStorage/cookies,
  client-side crypto routines
- 🧩 **Obfuscation** — encoded/hidden strings and suspicious runtime calls
- 🖥️ **Runtime evidence** *(optional)* — a local headless browser that watches
  the live page: network traffic, DOM sinks, `eval`, storage, cookies, and
  scripts loaded only after execution

Every finding id, its plain-language meaning and the usual fix are documented
in the **[rule reference](docs/RULES.md)** (same page, hosted:
`https://<site>/rules/`) — generated from the engine's own rule registry, so
the docs and the reports always agree.

## Why the results are trustworthy

ScriptSentry is built to **avoid crying wolf**. It separates three things many
scanners mix together:

| Question | Answer |
|----------|--------|
| **How bad would it be *if real*?** | Severity — Info → Critical |
| **How certain is the *evidence*?** | Confidence — low → high → confirmed |
| **What's the analyst state?** | Open · Needs review · Confirmed · False positive · Informational |

A regex hit is **not** treated as proof. A static source→sink path is reported
as high confidence but stays **Open** — encoding, framework sanitizers, or
unreachable code may still neutralize it. **Confirmed** is reserved for
demonstrated/deterministic proof (for example, `eval` actually executing in the
captured page) or your own manual verification.

The dashboard therefore splits results into:

- **🚦 Actionable Findings** — things that warrant investigation or remediation.
- **👁️ Security Observations** — interesting behavior that is *not* a proven
  vulnerability (API surface, obfuscation, inventory, patterns without a flow).

Each finding also shows an **analysis quality** rating and any **limitations**
(e.g. "dynamic property access unresolved"), so the tool never pretends to
understand JavaScript constructs it didn't fully model. The risk score is a
bounded **0–100** with an itemized breakdown of exactly what contributes to it,
plus an **investigate-first** priority list.

---

## How it works

1. **Discover.** Point ScriptSentry at a URL and it walks the page like a
   browser would: inline scripts, `<script src>` and module tags, preloads,
   dynamic `import()` / `require()` edges, and bundler chunk references
   (Webpack, Vite, Next, Parcel). Direct `.js`/`.mjs` links are analyzed as
   the target themselves. Paste or upload code and you skip straight to step 2.
2. **Parse every script with the best engine available.** A real JavaScript
   AST (tree-sitter, falling back to esprima, then conservative line-based
   patterns) turns each file into a behavior model — no string-only guessing.
3. **Model behavior, not just suspicious strings.** Taint analysis follows
   data from sources (`location`, `postMessage`, storage, cookies, forms,
   network responses) to sinks (`innerHTML`, `eval`, redirects, `fetch`),
   with alias/property tracking and sanitizer awareness. Secrets, crypto
   misuse, dependencies, API surface and obfuscation become evidence the
   model can reason about.
4. **Verify what's provable.** Optionally rerun the page in a local headless
   Chromium: live network calls, DOM sinks, `eval`, storage and cookie access,
   and scripts that only load after execution. Each finding carries severity,
   confidence, triage status and analysis quality — never an overclaim.
5. **Explain and triage.** The dashboard renders an itemized 0–100 risk score,
   an investigate-first priority list, Actionable Findings vs. Security
   Observations, per-script inventory, and exports (HTML/TXT/CSV/SARIF/JSON).

Everything above runs on your machine. The hosted page is only the interface.

---

## Quick start

Requires Python 3.10+.

### Option A — one file (no clone needed)

Download just [`scriptsentry.py`](scriptsentry.py) and run it. On first run it
fetches the engine from the official GitHub repo, installs dependencies, and
starts — everything stays local:

```bash
python3 scriptsentry.py --port 8000
```

The engine is cached under `~/.scriptsentry/bootstrap/` and reused on every
later run — the launcher never re-downloads it on its own. After fixes land in
the repository, refresh your local copy with:

```bash
python3 scriptsentry.py --update
```

You can also grab it straight from the hosted dashboard: the setup modal (shown
when the local engine isn't running) has a **⬇️ Download scriptsentry.py**
button.

### Option B — install with pip (or pipx)

```bash
# Installs the engine and the `scriptsentry-server`/`scriptsentry` commands
pip install .
scriptsentry-server --port 8000
```

`pipx install .` works too and keeps the tool in its own isolated
environment. The same package is what the Docker image runs.

### Option C — clone the repo

```bash
# 1. Get the project and install dependencies
git clone https://github.com/AmitPal-CyberBuddy/ScriptSentry.git
cd ScriptSentry
pip install -r requirements.txt

# 2. (Optional) enable the local headless-browser runtime pass.
#    Skip this and URL scans still work with static analysis only.
python -m playwright install chromium

# 3. Start the dashboard
python3 server.py
```

### Option D — Docker

```bash
docker build -t scriptsentry .
docker run --rm -p 8000:8000 scriptsentry
```

The image preinstalls Playwright's Chromium, so the optional runtime-evidence
pass works out of the box.

### Pairing the dashboard

Open the URL the server prints (default `http://127.0.0.1:8000`). Locally, `/`
serves the **analysis console** (`webui/tool/index.html`) directly; the
overview/landing page lives at `/home/`. On startup the server prints a
one-time **engine pairing token** — paste it into the page's setup dialog when
prompted (the header's animated engine pill opens it). The token stays in that
browser tab only and is sent as an `X-ScriptSentry-Token` header.

### Three ways to analyze

- **Paste JavaScript** into the editor and hit **Analyze Code**.
- **Upload files** — switch the editor to **📁 Upload files** and drag & drop one
  or more local `.js` / `.mjs` / `.cjs` / `.jsx` / `.ts` files; they're analyzed
  together with per-file attribution. Files are read in your browser and sent
  only to the local engine over the paired channel — nothing is uploaded to a
  cloud.
- **Enter a target URL** and choose a profile (Fast / Balanced / Strict),
  recursion depth, file cap, and worker count, then hit **Analyze Target**.
  Hover the **?** next to each option for a one-line explanation of what it
  controls.

### Command line

```bash
# CLI combined assessment: recon + vulns + fuzzing + JS (existing CLI default), consolidated report
python3 main.py --vapt https://example.com --profile balanced --format all

# Narrower passes: recon only, or web vulnerabilities only
python3 main.py --vapt https://example.com --scan-type recon --profile fast
python3 main.py --vapt https://example.com --scan-type vuln --fail-on high

# Lab target on a private address (opt-in for this run only)
python3 main.py --vapt http://10.0.0.5 --no-private-block --format html txt

# Scan a live site (discovers & recursively analyzes every script)
python3 main.py https://example.com --profile balanced --format all

# Scan local files or a whole directory (same engine as the dashboard;
# walks .js/.mjs/.cjs/.jsx/.ts/.tsx, skips node_modules and .git)
python3 main.py ./dist bundle.js --format sarif txt

# Reports are written to output/ by default, or wherever --output points:
# report.txt / .json / .html / .csv / .sarif / api-surface.openapi.json
```

Mix URLs and local paths in one command; a dead URL never discards the
results of the other targets.

**CI gate:** `--fail-on {critical,high,medium,low,none}` exits `1` when any
*actionable* finding (observations excluded) reaches that severity — the hook
a pipeline gates on. Exit `2` means an operational error (nothing was
scanned), so a broken target never silently passes a gate:

```bash
python3 main.py ./dist --format sarif txt --fail-on high --output ci-report
```

**Baselines: fail only on what is new.** `--fail-on` alone answers "are there
findings?" — the wrong question for a codebase that already has accepted
ones. A baseline answers the question CI actually needs ("is this run worse
than the accepted state?"):

```bash
# Once (e.g. on main, or locally): snapshot the current findings…
python3 main.py ./dist --fail-on low --save-baseline scriptsentry-baseline.json

# …commit the file, then gate every future run on what changed:
python3 main.py ./dist --fail-on low --baseline scriptsentry-baseline.json
```

With `--baseline`, only findings that are **new** or **worsened** (severity
raised, or an observation that came back actionable) count against the exit
code; known findings stay in every report — the report never lies, only the
gate narrows. Baselines are deterministic (sorted fingerprints, no
timestamps), so they diff cleanly in review, and a missing baseline file
behaves like an empty one: everything counts as new, the safe direction.
Findings are identified by the same line-independent fingerprint the history
diff uses, so an unrelated edit above a finding does not flip it to "new".
Updating a baseline — accepting a finding — is a visible, reviewable act:
commit the file.

**Watch mode:** `--watch SECONDS` re-scans the target(s) on an interval and
prints what changed between cycles — new, worse, improved and
no-longer-detected findings, identified line-independently (the same
fingerprint as baselines and the history diff), so cosmetic edits don't
noise the diff:

```bash
python3 main.py https://example.com --watch 60 --fail-on high
```

Ctrl+C stops the watch (exit 0). With `--fail-on`, the first failing cycle
exits 1 — watch mode is monitoring, and a gate that keeps running after
turning red is a gate nobody watches.

**Triage that follows a finding.** On the dashboard's Findings tab, the status
chip cycles a finding through *open → needs review → confirmed → false
positive → informational*. Decisions are stored by the engine (not the
browser), keyed by the same line-independent fingerprint the diff and
baselines use — so a decision follows a finding across scans and line edits,
and it ships in exports: CSV gains `triage_status`/`triage_note` columns, a
false positive becomes a SARIF suppression (GitHub code scanning shows it as
dismissed), and reports mark triaged findings in plain language. The CLI can
annotate its written reports the same way with `--triage` (off by default — a
report is hermetic unless you ask). Triage does **not** change `--fail-on`
exit codes: gating is the baseline file's job, and a local database silently
changing CI results would be a nasty surprise. Your decisions are your data:
they appear in the storage panel's inventory, ride along in the history
export, and are deleted by "delete all data".

Launch the dashboard directly from the CLI:

```bash
python3 main.py --serve --port 8000
```

Optional AI-style summary (not required for any core analysis). By default
`--ai` is `disabled` — no model is called at all. `--ai ollama` calls a
**local** Ollama server, and `--ai openai` calls any **local**
OpenAI-compatible server (LM Studio, llama.cpp server, vLLM). Both are
privacy-first — code never leaves your machine — and both fall back to the
built-in rule-based summary if the model server is offline:

```bash
# Ollama (default endpoint http://localhost:11434)
python3 main.py https://example.com --ai ollama --model llama3.2

# LM Studio (default endpoint http://localhost:1234/v1) or any
# OpenAI-compatible local server (llama.cpp: http://localhost:8080/v1)
python3 main.py https://example.com --ai openai --model your-model-name
```

Flags: `--ai {disabled,ollama,openai}` (default `disabled` — no summary at all),
`--model NAME` (default `llama3.2`), `--ollama-url URL` (default
`http://localhost:11434`), `--openai-base-url URL` (default
`http://localhost:1234/v1`, i.e. LM Studio), `--api-key TOKEN` (only for local
servers that request one). Only structured findings — never raw source code —
are sent to the model, and the summary is written into the CLI reports
(TXT/HTML/JSON/CSV/SARIF); the dashboard itself stays model-free. Hosted cloud
providers are deliberately unsupported.

---

## Reading the dashboard

The console prints, too: File → Print (or `Ctrl/Cmd+P`) hides the input
chrome and outputs the analysis content on white — the same light print
theme the HTML export uses.

The interface is organized into five focused views:

1. **📊 Overview** — answers three questions up front: *is this app risky?*,
   *why?* (itemized risk-score breakdown), and *what should I investigate
   first?* (priority list). Charts and the detection snapshot sit below.
2. **🚦 Findings** — Actionable Findings to triage, and Security Observations.
   Click a finding's status chip to cycle it through Open → Needs review →
   Confirmed → False positive → Informational (stored only in your browser).
3. **📚 Scripts** — the script inventory: every discovered script with
   first/third-party attribution, sensitive reads, DOM/network writes, browser
   APIs, external destinations, load relationships, and a per-script risk
   score. Also includes the per-asset file details.
4. **🧠 Intelligence** — source→sink data flows, attack surface, secrets, and
   dependencies/transport.
5. **🖥️ Runtime** — the optional headless-browser evidence (network, console,
   DOM sinks, eval, storage/cookies, WebSockets, dynamically loaded scripts).

### Export a report

After any analysis, use the header buttons (or the API/CLI) to export:

- **HTML** — polished, shareable report; prints as a clean light-surface
  report (severity colors kept, cards never split across pages)
- **TXT** — triage-friendly text report
- **CSV** — spreadsheet of findings (severity, confidence, status, source→sink,
  flow, quality, limitations)
- **SARIF** — SARIF 2.1.0 for GitHub code scanning / CI. Rules carry their CWE
  mapping (`cwe-79` …), a `helpUri` into the hosted [rule reference][rules-page],
  plain-language descriptions and a CVSS-style `security-severity`, so code
  scanning shows *why* a finding matters, not just an opaque rule id.

[rules-page]: https://amitpal-cyberbuddy.github.io/ScriptSentry/rules/

---

### Use it in CI (GitHub Actions)

The repo ships a composite action that installs the engine on the runner and
scans your checkout — the scanned code never leaves the runner:

```yaml
name: ScriptSentry
on: [push]
permissions:
  security-events: write   # for the SARIF upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Scan the JavaScript in this repository
        uses: AmitPal-CyberBuddy/ScriptSentry/.github/actions/scan@main
        with:
          targets: .              # files, directories or URLs (space-separated)
          fail-on: high           # critical|high|medium|low|none
          format: sarif txt
          output: scriptsentry-report
          # baseline: scriptsentry-baseline.json   # gate only on new/worsened
      - name: Upload findings to code scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: scriptsentry-report/report.sarif
          category: scriptsentry
```

Local targets are reported with repository-relative paths, so SARIF findings
map straight onto your files in the code scanning UI. This repository runs
the same action on itself (`.github/workflows/self-scan.yml`) as a live
example.

## In your editor (VS Code)

The [`vscode-extension/`](vscode-extension/) directory packages the same
engine findings into VS Code's Problems panel — commands
(`ScriptSentry: Scan Workspace` / `Scan Current File`), optional scan-on-save,
severity + CWE on every finding, a "Learn more" link into the hosted rule
reference, and findings you triaged as false positives in the dashboard stay
hidden. It's zero-dependency JavaScript; it finds the engine the same way you
run it (an explicit `scriptsentry.engineCommand` setting, the launcher's
`~/.scriptsentry/bootstrap/` cache, or a ScriptSentry checkout open in the
workspace) and everything stays local. See
[vscode-extension/README.md](vscode-extension/README.md) for setup and
settings.

## Host the UI, keep the engine local

You can host the dashboard front-end (for example on **GitHub Pages**) while the
analysis engine stays entirely on your own machine:

1. Publish the `webui/` folder (a ready-made workflow is in
   `.github/workflows/deploy-pages.yml`). It is a handful of static pages —
   `home/index.html` (overview, what it finds, how it works, setup, connect),
   `tool/index.html` (the console) and `changelog/index.html` (what's new) —
   plus `assets/` (favicons, app icons, web manifest, social card). GitHub
   Pages serves them at `/home/`, `/tool/` and `/changelog/`.
2. On your machine run `pip install -r requirements.txt && python3 server.py`.
3. Open the hosted page and enter the pairing token. It talks directly to your
   local `127.0.0.1` engine — **no code ever leaves your computer**.

The local engine only accepts loopback/GitHub-Pages origins, requires the
pairing token for analysis, rejects credential-bearing or private/loopback
target URLs, and pins each outbound hop to the public IPs it validated at scan
time (DNS-rebinding resistant) so it can't be abused as an open proxy.
Full hosting details are in [`DEPLOYMENT.md`](DEPLOYMENT.md).

---

---

## Your data: history, inspection & deletion

ScriptSentry has **no accounts, no profiles, no cloud sync** — everything it
keeps stays on the machine where the engine runs. Here is the full story:

- **Scan history lives in a local SQLite database** (`history.db`, WAL mode) in
  the engine's state directory
  (`~/.cache/scriptsentry`, or `$SCRIPTSENTRY_STATE_DIR`). Each entry keeps
  the target, when it was scanned, file/finding counts, a summary diff against
  the previous scan of the same target, and the full report payload (capped at
  16 MB per scan). Only the newest **200** scans are retained by default
  (`SCRIPTSENTRY_HISTORY_MAX` overrides it; `SCRIPTSENTRY_HISTORY=0` disables
  recording entirely).
- **Anonymous timing stats** (`eta_calibration.json`) help the engine estimate
  progress; they contain no scan content.
- **In your browser:** triage status changes go to `localStorage`; the most
  recent report and the pairing token for that tab go to `sessionStorage`
  (cleared when the tab closes). Only keys are ever described — never values.
- **Everything is inspectable and deletable.** The **💾 Data & storage** button
  in the dashboard header opens the trust panel inside the setup dialog. It
  shows live facts (history enabled/disabled, database and WAL sizes, scan and
  finding counts, oldest/newest scan, retention, stored report bytes) and lists
  your scans:
  - **View** any stored scan to reopen its full report;
  - **Delete** a single scan — or **🗑 Delete all history** (scans, findings,
    stored reports; anonymous ETA stats stay unless you wipe them too);
  - **🧹 Clear this browser's data** (triage statuses + last report, with an
    opt-in checkbox to also remove the pairing token and log the tab out);
  - **⬇️ Download all data** as one JSON export (scans, findings, diffs and
    stored report payloads) — useful before deleting anything.
- **Never stored at all:** cookie values, request bodies, localStorage values,
  form inputs, or the source of code you paste/upload outside the scan that
  uses it. Scan content never leaves your machine. The optional **Local AI
  triage notes** exist only in the CLI reports (`--ai`) — a local model reads
  structured findings, never your source, and the dashboard itself never
  calls a model.

---

## Privacy & security model

- **100% local analysis.** The hosted page is just the interface; all scanning
  happens against `localhost` via `server.py`.
- The runtime pass records URL/console text, DOM-sink values, and storage/cookie
  **key names only** — never cookie values, request bodies, or localStorage
  values. Dynamic script bodies are rescanned locally and then dropped from
  serialized evidence.
- The server binds to loopback by default, uses a process-scoped pairing token
  with `hmac.compare_digest`, enforces origin checks, and bounds request body
  and URL sizes.
- **DNS-rebinding resistant scans.** Each target is validated and resolved in a
  single step, then every connection is pinned to the validated public address
  literals (all address families); redirect hops are re-validated and re-pinned.
  Set `SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS=1` only when you are explicitly
  authorized to scan local/private targets.

### Engine environment variables

| Variable | Default | Purpose |
|---|---|---|
| `SCRIPTSENTRY_API_TOKEN` | random per process | Fixed pairing token (useful for scripted/demo runs) |
| `SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS` | off | Permit scanning private/reserved addresses (lab use). Cloud metadata endpoints (169.254.169.254, 169.254.170.2, 100.100.100.200, fd00:ec2::254) stay blocked in every mode |
| `SCRIPTSENTRY_ALLOWED_ORIGINS` | empty | Exact extra browser origins allowed to call the API |
| `SCRIPTSENTRY_HOST` / `PORT` | `127.0.0.1` / `8000` | Default bind address and port |
| `SCRIPTSENTRY_DEMO` | off | **Demo mode**: `/api/health` publishes the pairing token so a browser console can pair itself. Never enable on a shared machine. |
| `SCRIPTSENTRY_WEBUI_DIR` | auto | Serve the dashboard from a specific directory |
| `SCRIPTSENTRY_HISTORY` / `_MAX` | on / 200 | Scan history recording and retention |

Demo mode exists because a preview/container URL has no terminal to copy a
token from: the console probes the advertised token once and stores it in
`sessionStorage` only if it works. A normal engine never publishes it.

---

## Portfolio framing (VAPT roles)

ScriptSentry is deliberately scoped as an **evidence-first VAPT toolkit**, not
an exploitation framework. That distinction is the interesting part of the
work for Penetration Tester, Application Security Consultant, and Associate
Security Analyst (VAPT) roles, and this repository maps to it directly:

| Resume line | Where the evidence lives |
|---|---|
| "Built a local-only vulnerability assessment toolkit (Python, stdlib HTTP, SQLite)" | `server.py`, `api/`, `core/jobs.py`, `core/history.py` |
| "Implemented reconnaissance and web vulnerability checks mapped to OWASP Top 10 / CWE" | `core/recon.py`, `core/vuln_scanner.py` — every finding carries `cwe` and `owasp` |
| "Wrote bounded, rate-limited fuzzing and content discovery" | `core/fuzzer.py`, profiles in `config.py` |
| "Produced consolidated VAPT reports with explainable risk scoring and executive summaries" | `core/vapt_report.py`, exports at `/api/vapt/report` |
| "Enforced engagement safety controls: authorization gate, SSRF policy, private-target blocking, request caps, cancellation" | `webui/vapt/index.html` (auth checkbox), `core/url_policy.py`, `--no-private-block` opt-in, `api/vapt_routes.py` |
| "Tested the tooling itself: 700+ unit/contract tests including a headless console render harness" | `tests/test_vapt.py`, `tests/test_vapt_ui.py`, `tests/ui_smoke/` |

How to talk about it in an interview: pick one finding id (`missing_csp`,
`cors_wildcard`, `open_redirect`), show the probe, the evidence string, the
severity/confidence split, the CWE/OWASP mapping, and the remediation text the
report emits. The tool is honest about its limits — it reports triage signals
and never claims exploitation.

## Project status

ScriptSentry is under active development and has not shipped its first stable
release yet. The analysis is already useful for triage, but the interface and
the detection rules are still being refined — treat findings as signals to
investigate rather than a final verdict, and expect things to keep improving.

Every change is recorded in the [changelog](webui/changelog/index.html), and
the technical notes behind the design decisions live in [`docs/AUDIT.md`](docs/AUDIT.md).

---

## Getting help

- 🐛 **Found a bug — or a finding that's wrong?** Open an
  [issue](https://github.com/AmitPal-CyberBuddy/ScriptSentry/issues/new/choose)
  (a free GitHub account is required). For a wrong finding, the most useful
  thing to send is the snippet plus what the tool reported.
- 🔐 **Found a vulnerability *in ScriptSentry itself*?** Please don't open a
  public issue. Use
  [private vulnerability reporting](https://github.com/AmitPal-CyberBuddy/ScriptSentry/security/advisories/new)
  so it can be fixed before it is disclosed. See [`SECURITY.md`](SECURITY.md).
- 💼 **Connect on [LinkedIn](https://www.linkedin.com/in/amitpal-wb/)**.
- 🐙 **Browse the source** on
  [GitHub](https://github.com/AmitPal-CyberBuddy/ScriptSentry).

---

> ScriptSentry produces deterministic signals for triage — it is not proof of
> exploitation. Always validate findings with server-side behavior and manual
> review.
