# Optional scanner engines: nmap + Nuclei

ScriptSentry is now an **orchestrator**, not a replacement implementation of
nmap or Nuclei. Native recon/web/fuzz/JS checks always remain enabled for the
selected modules. You can explicitly add external engines through the CLI or
VAPT console. Installing a binary does **not** silently opt future scans into it.

Only scan systems covered by your written authorization. A full TCP scan and
service probes can disrupt fragile devices. HTTP templates are active tests,
not guaranteed harmless. Agree scope, rate and scan windows first.

## Install and configure

Install nmap through your trusted operating-system package manager, and Nuclei
from an official ProjectDiscovery release. Verify release checksums/signatures
according to your organization's supply-chain policy; do not run downloaded
install scripts blindly. Binary redistribution/license obligations are separate
from ScriptSentry's license; no binaries are bundled here.

```sh
# Example: Debian/Ubuntu
sudo apt-get install nmap

# From this checkout (optional, small YAML dependency; not needed by native/nmap)
python -m pip install '.[engines]'

# Install nuclei separately from https://github.com/projectdiscovery/nuclei/releases
# Put the verified executable on PATH, then download/update templates explicitly:
nuclei -update-templates

# Or use a reviewed, version-pinned template checkout:
# git clone https://github.com/projectdiscovery/nuclei-templates ~/nuclei-templates
```

Server-side configuration (not accepted as arbitrary paths/arguments from API clients):

| Variable | Default | Purpose |
|---|---|---|
| `SCRIPTSENTRY_NMAP_BIN` | `nmap` on PATH | Trusted nmap executable |
| `SCRIPTSENTRY_NUCLEI_BIN` | `nuclei` on PATH | Trusted Nuclei executable |
| `SCRIPTSENTRY_NUCLEI_TEMPLATES` | `~/nuclei-templates` | Installed, reviewed template directory |

External adapters currently require a **POSIX host**. Use Linux/container/WSL
for the scanner service when the dashboard is opened from another OS. Native
mode has no new binary or YAML dependency.

The integration CI targets pinned Nuclei **v3.11.1** and the runner's packaged
nmap. Other versions must be verified against the live fixtures before rollout;
unsupported flags are failures with diagnostics, never clean scans.

## Run

```sh
python main.py --vapt https://your-authorized-host.example \
  --engines native,nmap,nuclei --profile balanced --rps 5 \
  --evidence --output reports/assessment

# Connect-only recon (no root required)
python main.py --vapt https://your-authorized-host.example \
  --scan-type recon --engines native,nmap --profile fast
```

In the console select the nmap/Nuclei checkboxes. The paired
`GET /api/vapt/engines` endpoint reports installation/configuration readiness
without spawning a process. POST `/api/vapt/scan` accepts
`"engines": ["native", "nmap", "nuclei"]`. Binary paths, shell strings and
template paths are deliberately not remote API parameters.

nmap runs with the recon module; Nuclei with the vuln module. A selected engine
whose module is disabled is `not_applicable`, with a stated reason. Missing
binaries, missing templates, policy blocks, malformed output, timeouts and
nonzero exits remain visible under `engines` / `coverage_warnings`. Nuclei
exiting successfully without any successful upstream connection is `partial`,
not a clean scan. A successful TCP connection still does not establish that
every template completed or that the target is secure. Native
checks still run; **an unavailable external engine is not a successful external
scan**. Findings have an `engine` field in JSON, CSV, HTML, TXT and the console.

### Coverage and budgets

| Profile | nmap TCP ports requested | Each scan subprocess timeout |
|---|---|---|
| fast | top 100 | 60 seconds |
| balanced | top 1,000 | 180 seconds |
| thorough | 1–65,535 | 600 seconds |

nmap uses `-sT -sV --version-light -n -Pn --open`, one validated pinned address,
no NSE, SYN, UDP, OS fingerprinting, CIDR or additional targets. A service's
product/version/CPE is inventory, not a CVE match. External open-port findings
are **INFO with no fabricated CWE**. Both IPv4 and IPv6 literals are supported;
only the first validated address is scanned (not every address of a CDN).
Timeouts mean the requested port range was **not** completely covered.

The default external rate is 50. With an operator rate, nmap receives it as a
**packet/sec** maximum, Nuclei as a rounded-down **integer request/sec** maximum.
The Nuclei adapter refuses sub-1 request/sec settings instead of silently
rounding them up. nmap packet rates do not constitute a precise HTTP or
service-probe request budget. Native and external phases run serially, but each
has its own limiter; other concurrent jobs can add traffic. Rate metadata and
units are recorded in the report. Nuclei concurrency is bounded to four
participating templates. Version discovery (5s), YAML screening and template
validation (up to 30s) are additional setup time, not part of the scan timeout.
DNS lookup latency is also subject to the system resolver.

### Nuclei template policy

The adapter copies a snapshot of supported templates into a temporary directory,
records IDs and SHA-256s, validates it using Nuclei, and runs it with an isolated
HOME/config and sanitized environment. It reports accepted/rejected counts and
a manifest hash. The current supported subset is **structured HTTP templates**:

- Only `http` requests, rooted at `{{BaseURL}}` or `{{RootURL}}`.
- No `raw`/`unsafe` requests, code, JavaScript/flow, headless, network, DNS, file,
  multi-target workflows, self-contained or OAST templates.
- No external payload files, YAML aliases or symlinked templates. Host-header
  and Forwarded/XFF override probes remain excluded in this adapter.
- Known intrusive tags (`dos`, `fuzz`, `bruteforce`, `oast`, etc.) excluded.
  This filter is not proof that every remaining request is non-destructive.
- Redirects disabled. Out-of-scope requests are refused by the proxy even if
  a template tries to change destinations.
- No per-scan downloads, updates, cloud uploads, inherited user config, tokens,
  proxy credentials or Interactsh collectors. Internet template acquisition and
  updates are allowed as **separate operator actions**.

This is intentionally **not all upstream Nuclei capability**. Rejection counts
are coverage limits, not proof the target lacks the excluded vulnerabilities.
CVE/CWE IDs are copied only from the matching template's classification, never
inferred from banners; they still require analyst validation. Match locations,
template IDs, references and extracted evidence are retained. Medium confidence
denotes an automated match, not confirmed exploitation.

### Destination safety and process isolation

nmap receives a literal IP after all resolved addresses clear destination policy,
so it never performs a second target DNS lookup. Nuclei's screened HTTP requests
use an ephemeral loopback proxy pinned to the authorized origin and resolved IP.
Each HTTP request/CONNECT is scope checked; no cloud metadata target or
cross-origin connection is permitted. Private targets need the explicit lab
override; metadata remains forbidden even in that mode, including DNS aliases,
legacy numeric IPv4 and IPv4-mapped IPv6 forms.

Subprocesses use fixed argument arrays, no shell, no stdin, separate bounded
stdout/stderr, timeouts and whole-process-group cancellation. Combined output
is capped at 16 MiB per scan child. A partial result cannot masquerade as full
coverage. Raw bounded stdout/diagnostics and template manifests are included in
the `engines` JSON/evidence archive; handle exports as sensitive assessment data.

**This is not an OS sandbox.** Trust the installed executables and reviewed
template library. Do not run attacker-supplied binaries/templates on a machine
holding secrets. For high-assurance/untrusted workloads, deploy the service in
a dedicated unprivileged worker/container with OS-level egress rules, resource
quotas and no cloud IAM credentials. An HTTP proxy does not sandbox arbitrary
code; that is why executable/raw-socket templates are not offered here.

## Verification and honest limits

```sh
# Deterministic unit + controlled proxy/process tests; no binaries needed
python -m unittest tests.test_scan_engines -v

# Real binaries, ONLY against test-owned loopback HTTP fixtures
SCRIPTSENTRY_ENGINE_LIVE_TESTS=1 python -m unittest tests.test_engine_live -v
```

`tests/test_engine_live.py` checks nmap HTTP service identification and Nuclei's
one planted template match / zero matches on the hardened counterpart. The
engine CI installs both binaries and runs these fixtures. This is an adapter
contract test, **not a broad CVE recall/false-positive benchmark**. The existing
native controlled-target accuracy numbers do not measure Nuclei's whole library.

During this implementation, real nmap (source build 7.993SVN) identified our
loopback HTTP fixture on port 8080, including service/version/CPE fields. Real
Nuclei could not be downloaded in this sandbox because its GitHub release asset
redirect host is network-restricted; its local real-binary test remains
unverified here. Parser/process/proxy/selection tests are not a substitute for
that live test. Run the pinned engine CI before treating this adapter as
production validated. No claim of superiority to nmap/Nuclei is made.


## Evidence correlation and offline hand-off

Reports now include deterministic observation `evidence_id`s and conservative
`related_observations` groups. Native port inventory can be linked to nmap's
inventory at the same literal TCP address; native sensitive-file observations
can be linked to a Nuclei match at the exact same endpoint. These links **do not
merge vulnerabilities, increase confidence or confirm a finding**. Findings at
different paths, query values, schemes or ports stay separate, even if they
share a CWE. Structured triage decisions are scoped to engine/location/rule and
matcher rather than carried across endpoints.

With `--evidence`, findings and related groups are archived alongside engine
output. Verify archived bytes without reaching any target:

```sh
python -m core.vapt_evidence reports/assessment/evidence
```

SHA-256 manifest verification detects changed/missing files; it does not prove
author identity or protect against someone rewriting both manifest and files.
See [the evidence methodology](VAPT.md#keeping-the-evidence) for the precise
scope, legacy triage behavior and controlled grouping measurements.

A continuation smoke also ran native recon plus real nmap on the same controlled
loopback HTTP fixture: both observations linked to `tcp://127.0.0.1:8080`, stayed
separate findings, and all four resulting archive files passed offline integrity
verification. Only native external DNS-record discovery was stubbed to keep
that test's real network traffic on loopback. This path is now part of the
opt-in live-engine test.


## Authenticated mode boundary

Native HTTP phases now accept ephemeral exact-origin Bearer/Cookie credentials
with protected-endpoint verification and output scrubbing. **Nuclei + auth is
rejected**, not run anonymously: HTTPS CONNECT cannot inject headers safely and
credentials are not put into argv or inherited user config. Optional nmap
inventory remains available without receiving HTTP credentials. JS workers and
browser sessions likewise do not yet propagate these headers. See
[authenticated scan setup, tests and limitations](AUTHENTICATED_SCANS.md).
