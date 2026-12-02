# Chrome companion learning layer: page-load cost (Dec 1, 2026)

Measured with `node tests/browser/learner-perf.mjs` (headless Chrome 158, macOS, fixture lists). Each run: 40 measured
loads of a page with 120 third-party images, scripts and beacons from eight unlisted hosts, every request carrying an
identifier-like query value, so every request passes the learner's observers and none is blocked by a list. This is a
worst case; ordinary pages make fewer third-party requests. The Mac was under heavy load from other work (load average
50 to 110), so wall-clock numbers are noisy; runs were interleaved and the table gives the median of per-run medians.

| Build | Page load, median ms | Worker JS CPU per 40 loads | All Chrome CPU per 40 loads |
| --- | --- | --- | --- |
| No extension | 134 | - | 8.3 s |
| main before this change (learner on `onBeforeSendHeaders` + `extraHeaders`) | 363 | 3.7 s | 16.9 s |
| This change, observers removed (everything else identical) | 224 | 1.8 s (4 runs) | 13.6 s |
| This change | 260 to 325 (two run sets) | 2.5 s | 16.2 s |

- Step 1 alone (no `extraHeaders`, cookie evidence from a cached `chrome.cookies.getAll` per party): CPU inside the
  webRequest observers fell from 0.45 to 1.1 s to about 0.3 s per 40 loads; the learned parties and actions were
  identical (detection unchanged).
- The whole learning layer (observers, telemetry, tiers, decorations, first-party cookies, classifier lookups) costs
  about +29 ms per page load on this page (paired runs: +20, +23, +35, +50 ms) and about 0.3 ms of total Chrome CPU
  per third-party request, and still less than the learner on main alone.
- Most of the remaining gap to no extension is not the learning layer: it is declarative rule matching and the policy
  reconcile that runs on every navigation (`reconcile()` digests and compares the full dynamic rule set).
