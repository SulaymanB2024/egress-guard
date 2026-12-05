# Evaluation lab: how trackable is a browser?

The lab measures, with numbers, how much a browser gives away to trackers and fingerprinters, with and without
Egress Guard. It is a test instrument, not part of the shipped extension or package.

```bash
node lab/run.mjs
```

That one command builds the companion from `HEAD` with the production build command and the real lists, runs every
configuration in disposable headless Chrome profiles, saves the run, compares it with the previous one, and writes
`.cache/lab/report.html`. A full run takes about seven minutes.

| Option | What it does |
| --- | --- |
| `--configs chrome,standard` | Run some configurations: `chrome`, `dns`, `relaxed`, `standard`, `standard+dns`, `strict`, `noscript`, `isolated`, `shield`, `standard+shield`, `blend`, `blend+shield` |
| `--ref origin/main` | Build the companion from another commit |
| `--worktree` | Build it from the working tree, uncommitted changes included |
| `--extension DIR` | Use an unpacked build you already have |
| `--only hsts` | Run only the tracking cases whose id starts with this |
| `--loads 20` | Page loads for the score card's cost column (default 20) |
| `--real-sites` | Visits to the real-site sample in Chrome and Standard; `--sample FILE` another sample, `--hosts a.com,b.com` only these sites, `--sites N` the first N, `--jobs 4` sites at a time (up to 6), `--shots DIR` a screenshot of each home page, `--before DIR` a second companion build loaded beside this one so a change is compared site by site, `--resume FILE` finishes a run that stopped |
| `--adversaries` | Public tracker pages (CreepJS, FingerprintJS, Fingerprint.com, ThumbmarkJS, BrowserScan, Pixelscan, incolumitas) in fresh profiles of Chrome, Standard and the shield: same ID every time, and the bot gate |
| `--adversary fppro,browserscan` | Only these pages (implies `--adversaries`) |
| `--profiles 3` | Fresh profiles per configuration for the linkability grid (default 3, at least 2) |
| `--cost-study --before DIR` | Compare the parent Standard companion with the candidate (`--extension DIR`, or the normal build flags). Default per-change work gate, including renderer CPU, heap and rule/payload growth. |
| `--cost-study --wall-clock` | Quiet-window timing; with `--before DIR`, compare the parent and candidate. Without a parent, characterize the Chrome-to-Standard baseline. Plain `--cost-study` without a parent also uses this mode. |
| `--max-rounds N` | Cost-study round limit (at least 30; default 60 for work, 300 for wall-clock) |
| `--rerender` | Rebuild the report from the latest saved run |
| `--runs DIR` | Where runs are kept (default below) |
| `--behavior` | Input timing a page can measure (pointer rate, wheel steps, key dwell and flight), raw and through the macOS input shaper |
| `--out FILE` | Also write the run as a native report for the privacy evaluation runner (a new file) |

`LAB_TRACE=1` prints every request the local server answers.

The lab is also the privacy evaluation runner's `tracking` profile:

```bash
python3 -m egress_guard.evaluations --profile tracking --extension /path/to/build/chrome
```

The runner gets one row per tracking case at Standard and one summary row per measure for every other level.
Plain Chrome is the positive control: a case earns PASS only if the same case was tracked in plain Chrome during
the run, otherwise it is NOT COVERED. Tracked cases, and a fingerprint that links sites, are listed as exposures.

## What it measures

**Fingerprint.** `collector/` reads about 110 attributes in the page: canvas, WebGL and WebGPU, audio, fonts by
measurement, speech voices, media devices, screen and window, CSS media queries, time zone and Intl, navigator and
Client Hints, math and engine quirks, timer resolution, WebRTC, permissions, storage quota, battery and sensors, plus
the HTTP headers the server saw. Each is read on site A, again on A, on site B, after a restart, and on both sites in
two more fresh profiles, which gives its stability. Nine families are also probes in the evaluation registry
(`collector/probes.mjs`, appended to `tests/browser/fingerprint/registry.mjs`), so the lab and Codex's fingerprint
runner read them with the same code. Its entropy comes from published population studies (`data/entropy.json`) or
is reported as unknown; it is never guessed.

**Lies.** A patched API is itself an identifying signal. `collector/lies.js` adapts CreepJS's prototype lie checks
(see NOTICE.md); `collector/index.js` adds value checks (canvas or audio that change on every read),
`collector/traps.js` adds noise traps whose native answer is exact (a 0 Hz oscillator renders silence, random opaque
pixels and written audio samples read back unchanged, layout boxes agree across four APIs and return after a move), and
`collector/realms.js` compares the page with an iframe and a worker.

**Linkability.** Every pair of visits in the profiles-by-sites grid goes to the linker: site pairs (one profile, two
sites) and profile pairs (two fresh profiles). The share that link, and the median matching bits, are the measure for
anti-fingerprinting work: both should reach zero with no new lies. `surfaces` ranks what the links rest on: each
correlation group's median bits, its share, the bits left once it and every group above it stop matching, and how
many groups must stop matching before a pair falls under the line. The report shows it for Standard.

**Tracking.** `suite/tests.mjs` holds 17 techniques in 35 cases: third-party and partitioned cookies, third-party
storage, ETag, cache, HSTS and favicon supercookies, bounce tracking, link decoration, window.name, cookie syncing,
pixels and beacons, first-party analytics proxies, CNAME cloaking, referrer leaks, fingerprinting vendors and the
browser's advertising APIs. Each case has a listed variant (a real tracker hostname on the block lists) or an
unlisted one, or both. The tracker itself is the judge: a case is tracked when the identifier it handed out on the
first visit comes back on a later one, or when the data it wanted arrives. A visit ends only once every request the
page sent has had its response (at most 5 s), so a beacon or keepalive fetch the tracker hears after the page is done
still counts.

**Site boundaries (Dec 5, 2026 audit).** The card already navigates to `site-a.test` and `site-b.test`, with
unlisted third parties under `widgetly.test` and `partnerly.test`. Listed variants keep their real tracker hostnames
so the actual filters match. The host resolver maps sockets to the lab's loopback port; the URLs retain those
separate registrable domains. All 35 current cases have valid registrable hosts, and all 11 cross-site journeys
have different publisher sites and distinct third parties. First-party analytics and CNAME controls deliberately
share a registrable domain with their publisher. The two `respawn` cache cases deliberately revisit the same
publisher after clearing site data so they measure same-site re-identification.

No fixture hostname migration was necessary. The two latest complete retained card runs before this audit
(`ef6fd4f`, Dec 4 23:14 UTC; `a16d3a1`, Dec 5 15:51 UTC) already used these boundaries:

| Configuration | Cases tracked, Dec 4 | Cases tracked, Dec 5 | Changed verdicts |
| --- | ---: | ---: | ---: |
| Chrome | 26/35 | 26/35 | 0 |
| Standard | 6/35 | 6/35 | 0 |
| Strict | 4/35 | 4/35 | 0 |

These are case-by-case comparisons of the retained runs, with the fixture URLs unchanged. The site-boundary
regression test in `test/site-boundaries.test.mjs` covers every declared journey and checks Chrome's receiver-side
Fetch Metadata, SameSite cookies and cache partitioning on the existing hosts. Both tests passed in Chrome
158.0.8127.108: the third-party requests reported `Sec-Fetch-Site: cross-site`, while the CNAME-shaped alias
reported `same-site`; first-party `SameSite=Lax` and `None` cookies were both received, while only `None` was
received as a third party. The cache resource fetched on the first A visit, was reused on the second A visit,
and fetched again on B.

**Shield.** The `shield` configurations apply `browser/core/shield.js` through the DevTools protocol, the channel the
companion would use through `chrome.debugger`: Chrome itself then reports the values in every frame, worker and request
header, so there is nothing patched for a page to catch. Client hints keep only major versions; the screen is a real
Mac screen and the viewport a few pixels inside the window, both drawn per top-level site and per session. The CPU
count is an Apple-silicon count drawn the same way and sent to the page, its frames and its workers alike: it is the
native value Fingerprint.com's visitor ID turns on (exit city, client-hint versions, screen size and readback noise do
not move it; see the December 4 ablation). Chrome's
storage quota override does not change `navigator.storage.estimate()`, so quota is left to a script layer.

**Blend.** `blend` is Standard plus the companion's Chrome privacy controls (`browser/core/browser-privacy.js`): WebRTC
kept to proxied routes and Do Not Track off, set through `chrome.privacy`, so nothing a page reads is patched. Headless
Chrome cannot grant the optional `privacy` permission, so blend runs load a lab-only copy of the build with it required;
the run fails unless the companion confirms the settings and Chrome reads them back. `blend+shield` adds the native
persona.

**Adversaries.** `--adversaries` loads public tracker pages in fresh profiles, side by side. If every fresh profile gets the
same ID, clearing everything did not make the visitor new. Chrome runs headless as itself, so headless scores are the
same in every configuration; what matters is the difference a configuration makes. CreepJS also prints a hash per
section (Navigator, Screen, Canvas 2d, Fonts and 19 more); the run sorts them per configuration into sections that vary
between fresh profiles and sections that stay stable, and names the stable ones that are not stock Chrome's. With one
person behind the browser a stable section links visits whether or not it matches stock Chrome, so the count to drive
down is the stable one.

**Bot gate.** Anonymity must never cost looking like a bot. Each page's own verdicts (bot, tampering, masking,
automation, lies, privacy-settings and rare-device flags; BrowserScan's authenticity percentage; incolumitas's failed
tests and Fingerprint.com's suspect score) are compared with plain Chrome's in the same honest-headless setup, which the
run always includes. A configuration fails on a flag Chrome never got, an authenticity under Chrome's lowest, or a risk
over Chrome's highest, and the run exits 2. Headless Chrome is itself flagged as a bot by some pages; what counts is
that no defense makes it worse.

**Behaviour.** `--behavior` replays one fixed session (a 1000 Hz mouse reaching and clicking a target, two trackpad
swipes with inertia and sideways drift, a typed phrase) into `behavior/page.html`, through the DevTools Input domain
with each event's own timestamp, so the page sees the recorded spacing. The shaped arm first runs the same session
through the input shaper's schedule (`macos/input-shaper`, `egress-input-shaper simulate`) and replays what it would
post. The page reports the effective pointer rate and tick jitter, wheel-step entropy and drift, key dwell and
flight, and checks that must hold with the shaper on: every event trusted, no `input` before its `keydown`, no
`keyup` before its `keydown`, clicks inside the target, and `scrollY` moving by the summed wheel deltas. Headless
Chrome gets no real HID input, so the event tap itself is checked by hand with the same page (see
`macos/input-shaper/README.md`). The shaper adds no page code, so CreepJS's headless and stealth scores cannot move
in the lab; the manual check confirms them in the owner's own Chrome.

**Real sites.** `--real-sites` visits each site in `data/real-sites.json` (a dated sample of about 200 sites in 15
categories) once in plain Chrome and once in Standard, each in a fresh headless profile deleted as soon as the site is
done: the home page scrolled to the bottom, two inner pages picked from its links (content addresses, never sign-in,
cart or legal pages; a link that turns out to leave for another business, as affiliate links do, is dropped with
everything it loaded and the next one tried) scrolled the same way, then the home page again in the same profile, so an
identifier set on the first visit shows when it comes back. Each page waits for the network to go quiet (at most 12 s). Every request the page,
its frames and its workers attempt is recorded over CDP: host, type, whether the extension blocked it, whether this
Mac's DNS filter or proxy stopped it (counted apart, never as the extension's work) and whether it carried an identifier
in its address, cookies or JSON or form body (the extension's own tests, counting a value that either its learned
detector or its hand rules call an identifier, and leaving out values every visitor sends alike:
font and feature lists, font subsets, file hashes, page titles and text, callback names, image sizes, browser names,
public app keys and search settings, `lib/identify.mjs`).

The report leads with one number: **trackers that received an identifier**, meaning the extension let one go to them. A
third party is a tracker unless its entry in `data/real-sites-id-hosts.json` names what a visitor would lose without it
(a bot or fraud check, sign-in, payment, consent, a paywall, the site's own company, signed media, a live video stream, a map, an accessibility tool, the chat or
shopping assistant the site offers), limited where
needed to some sites and request paths. A request whose only identifiers are a bot vendor's cookies (Cloudflare,
DataDome, Akamai, HUMAN, Imperva) is that bot check. Functional services are listed separately, each with its reason. A request blocked only once its response arrived (a rule on response headers) had
already been sent: it counts as received and is marked "delivered, then blocked". Reference-list
hosts (HaGeZi Pro++ and Threat Intelligence Feeds as cached by this Mac), requests reaching a server and per-site rows
follow. Each page also keeps health as counts (visible text, headings, links, images, sign-in, cart and subscribe
controls, covered or scroll-locked windows, script errors), to compare for breakage. Chrome runs headless as itself:
sites that refuse headless browsers, and sites this Mac's own filter blocks, are listed with that cause, never worked
around. A page that fails to load for a passing reason is tried once more. The run stops if free disk falls under 5 GB;
`.cache/lab/real-partial.json` holds what it had. Records keep host names, counts, request types, starred paths and
parameter, cookie and body key names, never values, in the private runs folder.

**Cost.** The card records median navigation time, requests sent and requests blocked on a page with ten common
trackers. For a change, compare two unpacked Standard builds on that page and the same article without third parties.

```bash
# Per-change gate, including when the Mac is busy
node lab/run.mjs --cost-study --before /path/to/parent/chrome --extension /path/to/candidate/chrome

# Quiet-window wall-clock gate; both artifacts must be the same ones as above
node lab/run.mjs --cost-study --wall-clock --before /path/to/parent/chrome --extension /path/to/candidate/chrome
```

The runner opens separate disposable profiles for the two artifacts. It warms them, alternates arm order on each
page, and bypasses the HTTP cache on every measured load. A complete load must reach the expected URL, execute the
publisher's app script, finish the load event and settle its requests. Missing metrics, failed navigations or an
inactive expected DNR ruleset invalidate the run. The candidate-minus-parent estimate is the paired
Hodges–Lehmann shift (the median of the Walsh averages of the matched per-round differences). Its signed-rank
interval assumes independent, symmetric paired differences. The possible stopping points are fixed before the
study: 30, 60, 120, 240, then the round limit as applicable. The interval's error allowance is divided across those
looks to retain at least 95% coverage per metric despite early stopping for precision.

The per-change work gate uses `Performance.enable({timeDomain: "threadTicks"})` and `Performance.getMetrics` in a
fresh measurement session for each navigation. Chrome can recreate its performance counters between documents, so
the runner reads each load from a new session instead of subtracting cumulative counters from a prior navigation.
The duration metrics use renderer-main-thread CPU time, including the lab's existing 400 ms post-load settle
window. `JSHeapUsedSize` is the retained heap after an identical explicit GC in both arms, with GC outside the
measured duration window. See [Chromium's Performance agent](https://github.com/chromium/chromium/blob/main/third_party/blink/renderer/core/inspector/inspector_performance_agent.cc).

On **both pages**, every selected interval must meet its upper bound and width limit. Work-gate budgets:

| Measure | Maximum upper 95% bound | Maximum interval width |
| --- | ---: | ---: |
| `TaskDuration`, `ScriptDuration`, `RecalcStyleDuration`, `LayoutDuration` (each, CPU ms) | +3 ms | 5 ms |
| `JSHeapUsedSize` (retained bytes) | +512 KiB | 512 KiB |

The study also measures packaged and enabled static rules, dynamic rules, session rules, regex counts, and the
bytes of declared and registered content-script JS and CSS. The payload counts each distinct referenced asset
once, with the sum across all declarations recorded separately (several site registrations can share one asset).
At the start and end of measured loads, packaged and
active rule counts, packaged and active regex counts, and total payload bytes each allow 1% growth from the parent
(rounded up), capped respectively at 500 rules, 10 regexes and 16 KiB. These are conservative structural guardrails;
the counts and heap are not conversions to page-load milliseconds. Larger structural changes need the qualifying
quiet-window comparison. The page metrics cover the publisher's renderer main thread; the separate nightly
wall-clock check is necessary to capture browser-process DNR, service-worker and cross-process costs.

**Wall-clock gate:** the 1-minute system load must be at most half the logical CPU count before the study starts and
throughout the loads. On both pages the paired elapsed-time upper 95% bound must be at most +3 ms, and the interval
width at most 5 ms. A wide interval that includes zero, a precise slowdown above the limit, or a study that reaches
its round limit without precision fails. Wall-clock mode omits the Performance instrumentation and explicit GC.
Work-mode elapsed times are diagnostic only. The CLI exits zero only
when its selected gate passes. Per-change results are saved as `*.cost-gate.json` under `--runs DIR`; the card's
separate Chrome-vs-Standard baseline stays in `*.cost.json`.

**Dec 5, 2026 qualification.** Chrome 158.0.8127.108, eight logical CPUs, 30 paired rounds for each control.
The parent was a frozen copy of the installed companion. The no-op loaded that exact artifact in both arms. A
second disposable copy added a document-start script on the two lab load pages, performing a fixed number of
integer multiplications and additions (200,000 iterations, 160 additional script bytes). A gross-slow control
performed 16,000,000 iterations. Neither synthetic artifact was installed on the owner's browser. All three had
35,189 packaged and active DNR rules and 938 regex rules; the parent content-script payload was 781,726 bytes.

| Control | 1-min load range | Tracker `TaskDuration` HL [95% CI], ms | Clean `TaskDuration` HL [95% CI], ms | Work gate |
| --- | ---: | ---: | ---: | --- |
| Identical artifact | 54.4–63.6 | +0.88 [−0.22, +1.87] | −0.59 [−1.94, +1.23] | PASS, all ten intervals precise |
| 200,000 iterations | 47.5–82.7 | +8.14 [+7.10, +9.23] | +8.54 [+7.35, +10.24] | FAIL, all ten intervals precise |
| 16,000,000 iterations | 58.6–85.0 | +760.81 [+727.06, +788.12] | +756.92 [+728.03, +779.22] | FAIL, round limit |

The near-slow control also added +8.75 ms and +8.83 ms of script CPU, while the no-op's script shifts were +0.03
and +0.01 ms. Measured elapsed shifts (trackers / clean) were +19.45 [−3.50, +41.05] / −2.65 [−14.90, +7.55] ms
for the no-op; −0.25 [−6.20, +4.85] / +1.05 [−4.75, +5.15] ms for the near-slow control; and +747.65
[+707.25, +787.25] / +750.35 [+716.55, +775.05] ms for the gross-slow control. The work gate separates the
no-op and both known slowdowns under contention; the 8 ms regression would have escaped an elapsed interval
that merely included zero. At load 80.76 the wall-clock command refused before opening Chrome. A qualifying
quiet-window calibration of these same controls is still needed for direct agreement with the elapsed gate.

**Score card.** Per configuration: fingerprint bits exposed, whether the fingerprint links sites, restarts and
profiles, lies detected, tracking cases that work, and page-load cost.

**Learner fixtures.** `data/learner-fixtures.json` maps each unlisted case to the learner that should catch it;
`test/learners.test.mjs` and `test/test_classifier_fixture.py` drive the learners with it.

## How it works

- `lib/server.mjs`: one loopback port answers both HTTPS and HTTP for every hostname. Chrome maps all names to it
  and trusts its certificate by pin, so real tracker hostnames are served locally, block lists apply, and nothing
  leaves the machine. `plain.*` hosts get an untrusted certificate so Chrome's HTTPS upgrade falls back to HTTP.
- `lib/browser.mjs`: headless Chrome over CDP, with the companion loaded and its level set through its own
  background handler.
- `suite/engine.mjs`: only the running case's routes answer, and every case gets its own tag in its URLs and
  hostnames, so one case's cache or HSTS state cannot leak into the next.
- `lib/score.mjs`: pure scoring. Two visits link when the matching, reload-stable attributes carry at least
  21.98 bits (log2 of the largest studied population, 4,145,408), in the spirit of FP-Stalker's tolerant matching.
  Within a group of near-duplicate attributes only the largest value counts. The total treats groups as
  independent, so it is an upper bound; compare configurations rather than reading it as absolute.
- `lib/companion.mjs`: builds the companion once per commit into `.cache/lab` and deletes older builds (about
  120 MB each).
- `data/findings.json`: the ranked gaps. The report marks each open or fixed from the latest run's own data.

## Results stay private

Raw attribute values describe this machine, so a run is saved under
`~/Library/Application Support/egress-guard/learn/lab/runs` with 0700/0600 permissions. The summary and the report
carry attribute names, stability and entropy, and values sealed with a local HMAC key (`lab/key` in that folder):
equal values compare equal across runs, but cannot be read back. A short list of harmless flags (GPC, webdriver,
ad-block detected) is shown as is.

## Limits

- Headless Chrome is not a desktop browser: it has no cameras, microphones or speakers, its window is set to
  1440 x 900, and a few values differ from what a person's Chrome would report.
- Everything is on loopback, so IP address, network timing and real DNS are not measured. The `dns` configurations
  simulate a DNS filter from the installed lists by making blocked names fail to resolve.
- Favicon and advertising-API cases depend on Chrome features that headless Chrome may have turned off; the report
  shows what was observed.

## Tests

```bash
node --test lab/test/*.test.mjs
python3 -m unittest lab/test/test_classifier_fixture.py
```
