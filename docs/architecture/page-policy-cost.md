# ADR: Prepare link policy only when it is used

**Decision — 2026-12-04.** Keep native DNR navigation protection and synchronous
click/copy cleaning. Do not instantiate redirector/scanner regex registries on
every document start. Prepare each family on its first actual lookup. Reuse
validated immutable shared exclusion arrays in the parameter policy, and memoize
their host-coverage decision within a lookup. The build already shares long
identical arrays; validation now takes advantage of that representation.

**Options.** Moving complete link handling to the service worker introduces an
asynchronous first-click gap; abandoning it would lose visible/copy-link
cleaning even though DNR still protects navigation. Splitting policy by the
current publisher would miss scoped *destination* parameters. A synchronous lazy
registry and validated data sharing preserve behavior without new permissions,
messages, remote lookups or per-site persistent state. Keep the existing GPC
fallback until Chrome's native preference is actually available and selected;
no page-visible fingerprint spoof or unsupported browser flag is introduced.

**Evidence.** With the current expanded-list/peer parameter artifact
(c3c94c4), 301 exact host/name/order and path decisions match. Sixty
interleaved fresh-context Node/V8 CPU pairs give first policy lookup
18.565 → 6.434 ms (paired −12.650, 95% CI [−13.731, −12.131]); subsequent
lookup 0.115 → 0.112 ms (−0.003 [−0.003, −0.002]). Link module startup
0.191 → 0.120 ms (−0.061 [−0.082, −0.048]); initialization plus first
activation 0.139 → 0.138 ms (−0.005 [−0.006, −0.003]). Reproduce with
`node tests/browser/page-policy-bench.mjs c3c94c4 BUILT_CHROME/core/param-data.js`.
Unit controls retain first-click redirects/scanners, source exceptions,
field/content/length validation and the logical cell ceiling.

**Native gate and cost.** Matched packages differ only in two core modules,
bundled worker and build metadata; all DNR files match. At c3c94c4 (after
the lists and peer parameter merges): 620 units, 80/80 real Chrome,
105/105 receiver cases unchanged (26/6/4, no new fingerprint lies).
Rebased onto the separately qualified consent-verifier parent aa1e743:
identical rule files, 51 directly affected units passed. The first 300-round
paired navigation study (061f72f) was **not converged** (5.3% widest): clean
27.60 → 27.10 ms, difference −0.50 [−2.05,+1.15]; trackers 53.85 → 51.30,
−2.55 [−5.40,+2.30]. Same-round medians +0.10 [−0.70,+1.05] and
−1.35 [−3.15,−0.30]. The final aa1e743 pair (300 rounds, separate
real-site job active) also **did not converge** (6.2% widest): clean
44.20 → 45.75 ms, difference +1.55 [−1.70,+5.40]; trackers 91.25 →
95.30 ms, +4.05 [−4.60,+11.50]. Same-round differences +1.70
[−0.50,+4.05] and +2.80 [−2.95,+6.60]. The latest medians are slower;
intervals do not resolve an effect. Cost/no-regression gate stays open.
No new real-site/visible-ad outcome claimed. Rollback: revert the two
modules; rule files, permissions and policy schema stay unchanged.
