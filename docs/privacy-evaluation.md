# Privacy evaluations

Run the same checks after a change and inspect what still gets through. The runner keeps **test failures**, **observed exposure** and **untested coverage** separate. It never changes the live proxy, DNS settings, browser profile or learned rules, and never schedules itself.

```sh
# Existing Python 3.12+ environment with the project's pinned dependencies.
python -B scripts/evaluate-privacy.py --profile quick --profile core

# Existing built companion; isolated headless Chrome, local origins only.
python -B scripts/evaluate-privacy.py --profile fingerprint \
  --extension /absolute/build/chrome

# Real browser + original-TLS controlled collectors, including functional controls.
python -B scripts/evaluate-privacy.py --profile browser \
  --extension /absolute/build/chrome

# All profiles in one report. No downloads or dependency installation occur.
python -B scripts/evaluate-privacy.py --profile all \
  --extension /absolute/build/chrome
```

`--chrome`, `--python`, `--source` and `--state` select existing tools, a matching source checkout and a private result directory. The wheel includes `egress_guard.evaluations`; its source-owned native/test harnesses require `--source /absolute/checkout` when run outside a checkout. `python -m egress_guard.evaluations` accepts the same arguments.

## What each profile establishes

| Profile | Runs | What a successful check means |
| --- | --- | --- |
| quick | Rule precedence, private accounting, address controls; browser protocol/GPC/hardening/measurement regressions | Those source-level invariants passed. Native browser behavior remains untested. |
| core | Existing collector and per-channel labs, actual pinned proxy, private original TLS origins | Positive delivery controls, channel accounting, functional requests and tunnel revocation met their assertions. Surviving first-party identifiers are shown as exposure. |
| browser | Native companion behavior suite, GA4 encoded-field delivery challenge, GPC receiver/realm challenge and native collector lab | Actual email-link, learning, consent, filtering, declared GA4 delivery and native branding controls completed. GA4 repeats against the same supplied artifact as its baseline; historical improvement remains separate. Unavailable native capabilities remain untested, including any missing positive emission. |
| fingerprint | 21 versioned probes; baseline/protected disposable headless Chrome, two fresh profiles per arm, two sites, repeated loads, same/cross-origin frames and dedicated/shared/service workers | Separates repeated/fresh-profile stability, availability, realm differences and explicit invariant failures. Stable observed panels remain visible even when the companion blocks known collectors. |

The fingerprint baseline uses no extension; the protected arm loads the supplied artifact. Neither arm inherits the owner's browser state. Raw canvas pixels, audio arrays, renderer names and screen values are discarded. Stored signatures use an ephemeral per-run HMAC key, which is not retained, so the report cannot become a persistent device-ID database. A stable signal on one machine is **not** an estimate of uniqueness, entropy, an anonymity set, or a percentage of all tracking stopped. Variable output also earns no resistance claim. The [fingerprint laboratory contract](fingerprint-lab.md) describes the modular registry, per-probe budgets, actual measured cost and context controls.

The proxy keeps admitted HTTPS content encrypted. An identifier delivered in an admitted first-party body is therefore an expected residual, which the report preserves as **LEAK**. Passing the lab's accounting controls does not convert that residual into privacy success.

## CreepJS and independent checks

[CreepJS](https://github.com/abrahamjuliot/creepjs) specifically tests prototype tampering, inconsistent privacy settings and difficult-to-fake APIs. The modular registry adds controlled observations around those methods; it is not presented as an upstream fork or substitute execution. To additionally execute an existing local built copy:

```sh
python -B scripts/evaluate-privacy.py --profile fingerprint \
  --extension /absolute/build/chrome --creepjs /absolute/pinned-creepjs-build
```

The local adapter waits for the upstream documented `window.Fingerprint` and `window.Creep` objects, compares keyed component hashes and reports prototype-lie totals and newly detected property names. Raw identifiers are discarded. It blocks external HTTP requests and disables non-proxied WebRTC UDP in both disposable arms; WebRTC routing is therefore outside this test. The fixture's two HTTP origins are treated as secure contexts only in those temporary Chrome processes, to support WebCrypto and workers. No system trust changes occur. A local copy that depends on external services or incompatible asset paths remains **NOT_TESTED**, rather than receiving a false pass. Supply a pinned, audited local build; no public mirror is automatically visited and no real fingerprint is uploaded.

The December 3 implementation run uses official upstream commit `10aa6724cd33a1015db1574211890518cd04f0cc`, with its existing `docs/index.html`, `docs/creep.js` and `docs/style.min.css`; no dependency installation or upstream code modification. Put an optional `SOURCE.json` beside the build with `repository` and `revision` to include the source pin in the private report; the runner always records the script's SHA-256. Source and script version identify the tool, not the device.

[BrowserLeaks](https://browserleaks.com/) provides separate IP, WebRTC, DNS, TLS, Client Hints and rendering checks; these answer different questions. [PrivacyTests](https://github.com/privacytests/privacytests) supplies broader browser isolation methods. Neither project's public results substitute for a run against EgressGuard. The [W3C fingerprinting guidance](https://www.w3.org/TR/fingerprinting-guidance/) distinguishes reducing an observable surface from increasing an anonymity set; this evaluation claims only the observed surface behavior.

## Results and release decisions

The default report is `~/Library/Application Support/egress-guard/evaluations/latest.json`, written atomically with mode `0600` in a `0700` directory. Each selected profile also has `latest-<profile>.json`; a quick run cannot erase an earlier browser/fingerprint result. The merged report records each profile's own timestamp, source revision and available artifact identity in `profile_runs`, and dates each check separately. The aggregate timestamp is the oldest included observation, while `last_run` describes the latest invocation. Differing sources remain visibly marked; earlier tests are never retargeted to a newer build. The previous merged snapshot is `previous.json`. Changed check states appear in `changes`.

Diagnostics receives the bounded `fingerprint_lab` summary and its configuration/catalog, not raw observations or per-run digests. No per-command logs, browsing history, account IDs or raw fingerprints are published. The producer and reader use the same outcome function; a profile that has never run remains `NOT_TESTED`, so a partial set of passing tests cannot yield aggregate `PASS`.

Checks use `PASS`, `FAIL`, `LEAK`, `ERROR` and `NOT_TESTED`. The aggregate is `FAIL` for an assertion failure or harness error; otherwise `ATTENTION` for observed exposure; otherwise `INCOMPLETE` for unavailable coverage; otherwise `PASS`. Unselected profiles remain listed explicitly. Missing or stale data is not a pass. Exit status is `0` for PASS, `1` for failures/errors and `2` for exposure or incomplete coverage, so a caller cannot accidentally treat unknown coverage as successful protection.

Subprocess deadlines bound each profile; timed-out checks receive no blocking credit. The runner terminates only its own test process group and removes its disposable origins and profiles. Native execution requires an existing executable and artifact and does not install or reload the user's companion.

For release review, compare the same profiles, corpus, browser version and artifact configuration; inspect newly failed checks, new exposures and functional-control regressions. A weaker observer, unavailable API or missing baseline is not an improvement. The historical learning backtests remain in [learning-evaluation.md](learning-evaluation.md): evaluate new-owner and time-separated cohorts at the same false-positive rate, retain hard negatives and uncertainty, and keep list-label agreement separate from independently observed tracking behavior. Repeated execution is explicit; adding a scheduled job requires the owner's approval.

## A native failure fixed by the evaluation

Chrome 158 rejected two existing email-navigation regexes (`links` rules 29 and 30) with `memoryLimitExceeded`. The full SFMC 80-hex and SparkPost 22/40-character recognizers remain unchanged. Compact GET-only candidate rules now route these links to local strict validation. A candidate that is not a genuine tracker resumes automatically only with a native-checked, exact-original-URL, GET-only exception for its tab, expiring after 15 seconds and revoked on navigation. An unsupported exact URL requires an explicit choice. Applicable Cookie/Set-Cookie stripping and conditional unsafe-referrer rewriting are installed and revoked with the same exact exception, above its allow but below deliberate Relaxed permissions; the policy comes from enabled packaged rules, never page messages. Threat and manual blocks and higher-priority header controls retain precedence. Automatic recovery neither grants a whole hostname nor replays a POST. The real browser tests cover a short signed functional lookalike, bounce-header preservation, the next genuine SFMC link on that same host, and SparkPost; the collector lab checks every artifact regex against Chrome's native API.
