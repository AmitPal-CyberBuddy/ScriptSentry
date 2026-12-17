# ScriptSentry analyst workspace

## Purpose
Help authorized testers configure a bounded assessment, understand actual engine
coverage, and review evidence without confusing automated matches with proof.
The VAPT workspace is the primary application. The same design system applies
to the JS analyzer, overview, help, rule reference, changelog, dialogs, recovery
screens and downloadable HTML reports.

## Direction
A spacious assessment studio, not a dense configuration form. Midnight canvas,
layered blue surfaces, a mint action accent, clear typography and tactile controls.
Live configuration reflects real selections, never fabricated scan statistics.

- Canvas #0a101b, sidebar #0c1422, surfaces #111c2c, border #26354c.
- Primary text #edf3fb; secondary #a1b2c9; action #69efd0; supporting accent #95baff.
- Geist variable for interface text; Geist Mono for hosts, evidence and measurements.
  Both are self-hosted under the OFL; no browser font/CDN dependency.
- 232px desktop navigation, fluid working canvas, sticky 292px live plan where it
  fits. Results switch to full width. Phone layouts stack rather than shrink.
- Visible focus, 44px primary touch actions, reduced motion, semantic tabs and
  disclosures, truthful empty/error/loading states. Preserve paired API/auth controls.
- One-shot entrance motion and short hover/pressed transitions reinforce hierarchy;
  no endlessly animated background, fake AI activity or moving target data.

## References and installation
Project-local skills: frontend-design, emil-design-eng, animate, mobile-native,
and impeccable. Sources/commits are recorded in skills-lock.json. They are
reference material, not runtime dependencies or authority over project security.
The Impeccable CLI bundle download is blocked in this sandbox; its upstream
GitHub skill was installed through the skills CLI instead. No hooks enabled.
Installer remote security assessments were skipped by the installer (reported
GitHub confirmation/rate-limit issue); no successful automated audit is claimed.

## Scope boundary
Engine state comes from the paired API. Empty and example states must be clearly
labelled; do not invent successful scans, CVE coverage or security scores.


## Site-wide implementation

- `webui/styles.css` owns shared fonts, tokens, navigation, controls, reading
  surfaces, analyzer results, setup/storage dialogs and responsive behavior.
  `webui/vapt/vapt.css` only adds assessment-specific structures/legacy rules.
- `tools/site_shell.py` is the single navigation source. Run it after editing
  navigation, then regenerate changelog/rules. Its `--check` gate runs in CI.
- `webui/shell.js` exclusively owns menu behavior on all six full routes,
  including Escape, outside-click and breakpoint reset. Scan controllers do not
  attach competing menu listeners. Resource pages show an engine setup link,
  not a fabricated live engine indicator.
- Root redirect and 404 remain lightweight recovery screens with inline visual
  fallbacks matching the shared palette when the stylesheet itself is missing.
- Downloadable reports use the matching dark palette on screen and a light,
  printable theme; they remain portable with system fonts and no remote assets.

## Verification coverage

Both optional browser contracts serve static files on loopback and intercept
API responses. `site_browser_smoke.py` checks all six routes, analyzer input
panes, all five result views using the labelled generated demo, setup/storage,
404 and root redirect. It checks 320/390/768/1024/1440px document overflow and
mobile menu behavior. With a local axe script it checks WCAG 2 A/AA and 2.1 AA
rules on desktop/mobile. The VAPT-specific contract covers scan lifecycle,
filters, triage, export and cancellation. These are UI checks, not vulnerability
accuracy measurements, full accessibility certification or real-device testing.


## Assessment-first product hierarchy

Assessments and history are the primary workspace. Standalone JavaScript analysis
lives under Tools as a supporting investigation capability; it is not marketed as
a second product. The overview explains scope → engines → evidence → triage.
The console's Combined assessment preset selects native recon/web/fuzz modules;
JavaScript is opt-in and the JS-only preset is no longer shown. Existing CLI/API
`full`/`js` values/defaults are preserved. Authenticated JS is unsupported, visibly
explained and still rejected rather than downgraded to anonymous execution.

Analyzer-specific styles are scoped to `data-surface="analyzer"`: clear source
selection, code editor, responsive configuration fields, focused actions,
underlined result navigation and flatter evidence lists. Shared palette, focus
and reduced-motion rules continue to apply; native controls stay zoom-safe on
mobile. No new runtime dependency or editor framework.


## Evidence workbench and Beta status

The JS tool is visibly Beta in shared navigation, its heading and assessment
module/result navigation. This is text, not a color-only indicator or tooltip.

Assessment evidence has a dedicated tab and its own filters, 25-record pagination,
coverage/authentication context and archive state. Ordinary finding cards disclose
the same shared evidence inspector. The analyzer reuses it for findings,
observations and flows. Native `details`/`summary`, labelled fields, inert escaped
`pre` blocks and polite status feedback keep review keyboard-accessible without
modals, nested card stacks or target HTML. Two-column metadata collapses on phones;
long values wrap and excerpts scroll vertically within a bounded height.

The inspector distinguishes no excerpt, redaction markers, display clipping,
source provenance and analyst triage. Clipboard denial and persistence rejection
have explicit feedback. IDs, confidence, correlations and archive integrity never
become “verified exploit” badges. Host-local paths are not links; no replay or
browser archive retrieval is fabricated. Product gaps and priorities live in
`docs/PRODUCT_PRIORITIES.md`.


## Studio interactions

The setup console uses descriptive preset cards and selectable module tiles.
Engines, existing-session auth, rate and archive controls live in an explicit
“Fine-tune” disclosure, not a competing wizard. Successful engine pairing
collapses to a manageable status row. A live plan mirrors target, profile,
selected modules/engines, access mode, archive request and scope readiness; it
never mirrors bearer/cookie/marker fields and does not claim estimated duration
or successful engine validation before launch.

A completed report enters review mode: setup and its side plan disappear, results
use the full canvas, and Edit configuration brings the original controls back.
Finding titles lead; rule IDs and provenance support them. Duplicate fix/location/
ID copy is consolidated into expandable evidence, with triage still directly
available. Coverage/archive summaries disclose full detail on demand while
keeping partial/failure states in their closed summaries.

Every full route has a local-only quick switcher (Ctrl/Command+K). Native dialog
focus containment, text search, arrow/Enter navigation, Escape and direct links
work without server requests or a framework. No credential, target or scan
content enters the switcher. Mobile has a labelled icon trigger.

All width/motion overrides follow shared workspace base rules. Browser contracts
exercise the switcher, live-plan updates, zero-module readiness, pairing collapse,
review/edit transitions, evidence, focus and responsive overflow; axe checks both
closed pages and the open switcher. Exported reports retain their light print theme.


## Preview and empty states

The development preview uses a separate `SCRIPTSENTRY_STATE_DIR`, so retained
local/test history does not masquerade as preview results. Existing history is
not deleted. New scans populate the preview's own history normally.

The analyzer starts with an empty editor; Try a sample is explicit. Assessment
pairing can be reused by the analyzer for the same engine origin only, and is
verified before showing ready. Offline and online-but-unpaired capability copy
are distinct. Evidence metadata that is absent is collected in an “Unavailable
report metadata” disclosure rather than repeating fake-looking cells. No missing
value becomes a successful check, invented timestamp, or fabricated finding.


## Preflight rail replaces the static plan card

The assessment sidebar is now an unboxed, actionable setup checklist, not a
read-only “LIVE CONFIGURATION” summary. A three-step count/meter represents only
entered target, selected coverage and acknowledged authorization. It never
represents target validity, engine availability or scan progress.

The next action focuses the missing target/coverage/authorization control and
only submits through the existing run handler when setup is complete. Focusing
authorization does not check it. Module chips synchronize in both directions
with the real checkboxes; profile/engine shortcuts open disclosures as needed
and move keyboard focus. Access/archive defaults remain in a compact disclosure.
Known authenticated JS/Nuclei incompatibility redirects the action to settings.
Busy state prevents a second submission. Reduced motion applies to meter/state
transitions and field navigation. The former tall boxed card and its obsolete
styles are removed.
