# Authenticated native VAPT scans

ScriptSentry accepts an **existing bearer token and/or session cookie** for the
native recon, vulnerability and fuzz HTTP checks. This is not a login bot,
credential attack, SSO/MFA integration, session refresh service or authorization
bypass. Use a dedicated, least-privileged test account with written permission
and a revocable, short-lived session. Authenticated GET probes can still have
application side effects: agree scope and a scan window.

## What is supported

- Static `Authorization: Bearer …` and `Cookie: name=value; …` headers.
- HTTPS application targets with certificate validation enabled. Plain HTTP is
  accepted only for literal loopback IPs when the private-target lab override is
  explicitly enabled. No public/private-network plaintext credential delivery.
- **Exact origin** scope: scheme + canonical hostname + effective port.
  Same-origin redirects may retain credentials; off-origin redirects/requests
  are refused before contacting their destination. A subdomain, another port or
  HTTPS-to-HTTP downgrade is outside scope. Metadata policy remains in force.
- A bounded verification endpoint check before and after the assessment, plus
  an anonymous baseline to reject public/login-page false confirmation.
- Per-call credentials isolated using context-local state. They are not set in
  process environment, passed to external engine argv, added to job snapshots or
  saved to browser storage.

**Unsupported combinations are rejected, not silently downgraded.** Disable the
JS module and do not select Nuclei for this mode. JS crawler workers/browser
sessions do not propagate these credentials, and a scoped CONNECT proxy cannot
inject HTTPS authentication headers into Nuclei traffic. These need dedicated
integration rather than an unsafe or unauthenticated fallback. Optional nmap
can still add unauthenticated TCP/service inventory; it receives no HTTP secrets.
Native TRACE/PUT/DELETE method probes are excluded while auth context is active.

## CLI setup

Create a local owner-only JSON file **outside source control**. The `.secrets/`
directory is ignored by this repository. The following is only the file format;
replace the placeholder locally, never paste real session credentials into chat,
source code or command-line arguments:

```json
{
  "headers": {
    "Authorization": "Bearer REPLACE_LOCALLY_WITH_TEST_SESSION_TOKEN"
  },
  "verify_path": "/api/me",
  "marker": "A stable value present only in the authenticated response",
  "expected_status": 200
}
```

For cookie authentication, use `"Cookie": "session=REPLACE_LOCALLY"` instead
of (or alongside) Authorization. Only these two header names are accepted;
Host/Forwarded/XFF overrides, Basic auth and arbitrary headers are not offered.
Header values cannot contain control characters, CRLF or non-ASCII data.

```sh
chmod 600 .secrets/vapt-auth.json
python main.py --vapt https://your-authorized-host.example \
  --scan-type vuln --profile balanced --engines native \
  --auth-file .secrets/vapt-auth.json --rps 2 --evidence --output reports/auth-scan

# Authenticated directory/parameter discovery:
python main.py --vapt https://your-authorized-host.example \
  --scan-type fuzz --auth-file .secrets/vapt-auth.json --rps 2
```

`--scan-type full` includes JS and is rejected with an actionable message in
this mode. The API/console may select the native modules `recon,vuln,fuzz`
explicitly to run them together. Existing sessions are not refreshed: rerun with
a new token/cookie if the session expires or rotates. Environment proxies and
netrc credentials are disabled for these HTTP requests, including the anonymous
baseline. Requests use their normal trusted CA store; untrusted/self-signed HTTPS
will fail verification rather than sending credentials with TLS checks disabled.

## Verification means one endpoint, not every route

`verify_path` must be an origin-relative path (e.g. `/api/me`). Redirects are not
followed for verification. The marker is a literal string, not a regex, and the
response body is bounded to 256 KiB with a 10-second transport timeout. The
expected status defaults to 200 and must be 2xx.

1. Fetch the endpoint **without supplied credentials**. If the status and marker
   already match, reject the configuration: that page cannot distinguish auth.
2. Fetch it with the supplied headers. If status/marker do not match, abort
   **before assessment probes**. The verification requests themselves did occur.
3. Run the selected native phases with exact-origin credential injection.
4. Repeat the authenticated check. Failure marks native coverage `partial` with
   an explicit warning; collected findings are retained.

Reports include `authentication.preflight_verified`, `end_verified`, the
credential *types* and excluded checks, not their values or the marker. A
successful pre/post check **does not prove** the session worked for every
intervening request, remained valid throughout, has a particular role, or that
all endpoints require authentication. There is no periodic refresh, per-route
access-control differential, role comparison, CSRF-token handling or automatic
login-form detection yet. Choose a stable protected endpoint/marker that really
identifies the intended account in your application.

## Console and API

Expand **Authenticated native scan**, enable it, supply token/cookie and a
protected path/marker, then uncheck JS and Nuclei. The credential and marker
inputs are cleared when the request is submitted. They are not put into
localStorage/sessionStorage or history by the UI. No automatic retry can restore
them after submission; provide a new session if needed.

The paired `POST /api/vapt/scan` accepts an in-memory `auth` object with the JSON
shape above. It does **not** accept a server-side file path. Validation rejects
unsupported combinations before creating a job. Credentials must reach the
scanner over a secure channel as well as reaching the application securely:

- Direct loopback scanner submission is allowed.
- For remote deployments, use an HTTPS reverse proxy and enable
  `SCRIPTSENTRY_TRUST_TLS_PROXY=1` only if that proxy **strips and replaces**
  `X-Forwarded-Proto` with `https`, and firewall the backend so clients cannot
  bypass the proxy. This opt-in header trust is not itself TLS or a firewall.
- The browser refuses credential submission to a non-loopback HTTP API URL.
  Demo pairing mode is for isolated previews, not shared production scanners.

API credentials are held in the active worker closure, not as fields on the
persistent/snapshotted Job. The service still requires its existing pairing token
and origin checks; application credentials do not replace scanner authorization.

## Output handling and limits

Before building finding/evidence/triage identities, the service redacts the
configured header values, bearer token and cookie values (including common URL
and JSON-escaped echoes). It also removes captured Authorization/Cookie/
Set-Cookie header fields and cookie inventories. Native HttpOnly findings no
longer include raw Set-Cookie values. Progress/errors are scrubbed too; reports,
history and evidence receive the scrubbed result. An `authentication.json`
summary is included when evidence is enabled.

This is **defense in depth, not comprehensive data-loss prevention**. Arbitrarily
transformed secrets (base64 fragments, hashed values, encrypted content), other
application data, unknown server-generated tokens in arbitrary response bodies,
or logging/tracing configured outside ScriptSentry may not be redacted. Treat
authenticated reports as sensitive. Request headers necessarily reach the
application, whose logs are outside ScriptSentry's control. Process memory and
the operator's input JSON file contain credentials; memory is not securely
zeroized and the input file is not automatically deleted. Revoke sessions after
use and keep the worker host isolated from untrusted users/templates.

## Controlled verification

```sh
python -m unittest tests.test_scan_auth -v
node tests/ui_smoke/vapt_console_smoke.js
```

The loopback fixture contains one protected `/.env` exposure. Bearer and cookie
modes each find **1/1 planted exposure**; an anonymous run finds **0** protected
exposures. Separate tests cover authenticated directory discovery, wrong-token
abort, rejection of a publicly visible verification marker, expired-session end
warnings, cross-origin redirect refusal, same-origin credential retention,
concurrent isolation, output/CLI/archive/history scrubbing and paired API use.
These are small controlled contracts, **not a general authenticated-scanner
recall/false-positive benchmark**, and do not validate real Nuclei execution.
