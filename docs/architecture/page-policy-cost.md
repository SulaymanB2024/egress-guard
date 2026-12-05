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

**Evidence.** On the built 126,828-byte packed policy, 296 exact host/name/order
and path decisions match the previous implementation. Sixty interleaved
fresh-context Node/V8 process-CPU pairs give first policy lookup 19.350 →
7.210 ms (paired delta −12.877, 95% CI [−13.598, −11.576]); subsequent lookup
0.124 → 0.126 ms (delta +0.001 [0.000, 0.002]). Link module startup 0.135 →
0.084 ms (delta −0.051 [−0.053, −0.050]); initialization plus first activation
has no resolved cost difference (−0.002 [−0.004, +0.007]). Reproduce with
`node tests/browser/page-policy-bench.mjs ba34cb0 BUILT_CHROME/core/param-data.js`.
Unit tests retain the complete first-click redirector/scanner behavior, source
exception boundaries, field validation, mutation checks and all logical cell
limits.

**Cost and rollback.** These are CPU measurements, not navigation timing or
new identifier-recipient reductions. The native Chrome suite, casewise 35-case
card and paired navigation cost study are the release gates. Revert the two
core modules for rollback; static DNR rules, source lists and stored policy
schema are unchanged.
