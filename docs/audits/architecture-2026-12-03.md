# Architecture and reliability review — December 3, 2026

Scope: source/runtime review across the package, separate Mac runtime, DNS, app,
browser and learning jobs; no private destinations reproduced.
This is engineering review, not a completed managed Security scan: that scan
could not start because its recorded checkout history did not match this checkout.

## Components and authority

| Component | Owning source / anchor | Boundary |
|---|---|---|
| Portable proxy and policy | `src/egress_guard/cli.py:36`, `addon.py:193`, `policy.py:145` | Loopback proxy; hostname and initial visible TLS-name decisions; HTTPS contents remain encrypted. |
| Authenticated dashboard | `src/egress_guard/dashboard_http.py:88`, `dashboard_app.py:39` | Private installation identity, one-use bootstrap, bearer session, exact-origin and CSRF checks. |
| Chrome companion | `browser/background-chrome.js` (`handleMessage`), `manifest.chrome.json:1` | Request-level DNR, content rules, local learning and explicit user controls; profile-scoped. |
| Native receipt bridge | `src/egress_guard/native_host.py:220` | Exact registered extension origin; fixed read-only commands; no policy mutation. |
| Mac runtime | Separate live checkout: `egress-guard/guard.py:450` | mitmproxy local capture and loopback listeners; additional process attribution, app learning and `/learn` ingestion. |
| DNS and native Mac UI | Sibling repository `egress-guard-dns/build_lists.py:469`, `app/Sources/` | dnscrypt-proxy lists and Swift app; DNS does not inspect payloads or control hard-coded IP/independent DoH traffic. |
| Offline learning | `learn/nightly.py:14`, `store.py:171`, `domain_nightly.py:118` | Existing nightly job, local SQLite aggregates, model environments, shadow predictions and learned feeds. Enforcement remains separate. |
| Edge DoH, phone control and counters | DNS repository `edge/src/worker.js:213`, `resolver.js:91`, `hub.js:29`, `phone_telemetry.py:46` | Token-path Worker, static list assets, Durable Object control/counters, Mac counter pull; phone profile selection remains device-owned. |
| Recovery and optional privilege helper | DNS repository `safety/guard.py:47`, `root/helper.py:58`, `phone/README.md:1` | Staged fail-open/recovery can reduce protection; optional helper exposes two fixed root actions, never request-supplied commands. |

## Findings addressed

1. **Nightly domain learning failed while reopening its ledger snapshot.** The
   installed job log recorded an SQLite open failure; the former backup used
   connection context managers without deterministic closing and left WAL-mode
   snapshots dependent on side files. `learn/domain_sources.py:79` now builds a
   private standalone snapshot, closes both connections, and atomically replaces
   the destination with a 30-second backup deadline. The reader closes on errors
   (`:134`). The nightly runner uses a unique temporary copy, closes its stores,
   and refuses stale-input training (`learn/domain_nightly.py:113`). A read-only
   snapshot and read of the actual live ledger succeeded; no raw records exported.
2. **Job failure was visible only in logs.** `learn/health.py:28` and `:74` provide
   bounded read-only status and atomic private health records. `learn/nightly.py:25`
   records each step's status, last success, duration, exit code and error class;
   retains 20 failures; and continues independent steps after import/run failures.
   No schedule was added. Fresh job health becomes available when this runner runs.
3. **Browser promotion used elapsed age instead of seven observed nights.**
   `learn/browser_classifier.py:371` now requires seven distinct prediction dates;
   duplicate runs and future-dated rows cannot supply extra nights. Threshold
   selection also requires at least 20 labelled positives (`:214`). Support and
   empirical list-label precision are reported without a confidence claim (`:264`).
4. **DNS correlation incorrectly erased possible proxy exposure.** In the sibling
   DNS repository, `telemetry/kpi.py:214` now retains every passed listed-host proxy
   attempt. Same-day DNS denials are separate correlation, not proof that those
   attempts were stopped. Top hosts remain visible; historical verdicts are
   recalculated from retained counts without rewriting stored history (`:528`).

## Remaining architectural and evaluation limits

- Public and live policy implementations differ: live `guard.py:537` checks
  explicit allows before threat data; public `policy.py:316` checks threats first.
  A migration must preserve or explicitly resolve that behavior. This release
  does not silently replace the live proxy or change its precedence.
- The package has no equivalent of the live app recorder, `/learn` ingestion and
  learned-proxy adapter. Learning code is repository-operated, outside the wheel's
  declared package (`pyproject.toml:32`). Browser rebuild/reload and DNS publication
  are separate delivery steps; a model prediction is not an enforced rule.
- Domain calibration and threshold selection use the same out-of-fold labels
  (`learn/domain_model.py:104`, `:207`). Grouped folds prevent direct owner overlap,
  but list labels are not independent truth; selected empirical precision is not
  a guaranteed future precision. Time-split evaluation (`:229`) and prospective
  shadow outcomes remain necessary before stronger claims or promotion changes.
- Initial TLS SNI, CONNECT authority and actual-address policy are distinct checks
  (`addon.py:356`, `:373`). ECH, later encrypted requests and content sent through
  allowed destinations remain opaque. Proxy passes indicate possible exposure;
  collector receipts are needed to establish delivery.

## Edge, phone and recovery boundaries

- DNS `WORK_RECORD.md:90` records November 21 Worker deployment; `:28` records a later
  publication hold. No later closure or phone-installation proof; README now distinguishes these states.
- Edge token checks precede routing (`edge/src/worker.js:28`); assets are private to
  the Worker binding. Missing list data forwards to security upstreams as degraded
  (`resolver.js:105`), so a working answer does not prove local-list coverage.
- Recovery deliberately permits automatic DNS/proxy/VPN reduction (`safety/guard.py:47`).
  The optional helper's former check/read race is fixed in source using pinned
  directory/file descriptors, ownership/link/mode checks, bounded reads and fixed
  argv execution (`root/helper.py:58`). Helper remains uninstalled; 8 synthetic tests pass.
- Current-tree check: no detected tracked credentials/raw traffic; generated token profile/config live outside Git.

## Validation and authority review

- Passed: 9 new health/snapshot tests, 26 existing domain tests, 16 browser
  classifier tests, and 47 focused DNS telemetry/accounting tests. New health and
  browser checks ran on the installed nightly Python. No live model retraining,
  feed publication or protection-service restart was performed by this lane.
- Source/attestation CLI checks: 32 passed after fixing macOS path identity
  (`scripts/compare-sdk-wire-drift.mjs:43`, `:109`); symlink and race protections retained.
- Source inspection found no established exploitable authority bypass in the
  reviewed entrypoints. Counterchecks: exact Host/Origin plus bearer/CSRF
  (`dashboard_http.py:210`, `:238`, `:348`); bounded exact-origin native commands
  (`native_host.py:220`, `:236`); independent authority/SNI and per-forward checks
  (`addon.py:356`, `:373`); extension-ID and extension-page mutation checks
  (`browser/background-chrome.js` (`handleMessage`, `fromPopup`, `handlePrivacy`)). Content grants also require
  trusted visible activation (`browser/page-guard.js:153`).
- Relevant existing boundary tests cover cross-site/rebinding, bootstrap replay,
  framing, native origin/request rejection, fragmented TLS and tunnel revocation.
  This targeted review does not establish security of every route, dependency,
  browser version, installed profile or separately maintained live adapter.

## Next product decisions

- Consolidate the live proxy and portable policy only after choosing explicit-allow versus threat precedence; preserve existing recovery and process exclusions in a migration test.
- Keep prospective shadow outcomes and independent-owner/time cohorts separate from list-label precision. The current empirical threshold does not establish a 99% future guarantee.
- Treat stable CreepJS surfaces and allowed first-party identifier delivery as open privacy boundaries. The proxy cannot inspect encrypted content; script-level noise did not earn fingerprint-resistance credit.
- Keep native Chrome artifact checks in the release path. Unit tests missed the compiled-regex limit and a recovery/header-priority interaction; native positive controls caught both.
