# Egress Guard 0.12.2 alpha

Browser protection opens with one site, its state, what was blocked, and one Pause/Resume action. Details and settings
are disclosed when needed. First run confirms Chrome’s real rule status and teaches pinning; optional choices stay
collapsed. The README and design review show current synthetic product captures at popup, phone and desktop widths.

Privacy fixes:

- Turning learning off drops queued sharing, including an off switch during native discovery.

- External domain enrichment is off by default. Exact-host consent, private-destination exclusions and a selected
  HTTPS resolver are checked before a query; local learning continues without enrichment.
- Browser aggregates use a separately registered native learning pipe. A proxy’s JSON identity is no longer trusted;
  there is no HTTP fallback. The receiver and whole-batch validation are now in the repository.
- Common path identifiers are redacted in both collector and receiver. Redacted placeholders cannot become endpoint
  blocking rules. Historical database rows are not silently rewritten.
- First-history cross-site popup names are cleared. Nested-frame static/dynamic meta referrers have a request-side
  ceiling. Functional hosts, same-origin requests and explicit repair scopes retain their documented behavior.
- Redirect cookies are matched by host/domain, path, store and partition. Existing cookie twins, refreshed sessions
  and typed navigations survive cleanup.

This release also contains the intervening browser companion, local learning, evaluation lab and fingerprint-vendor
blocking changes already on main. The experimental Shield remains in the lab; fingerprint linkability and cache
respawning remain documented limitations. Passing collector checks and privacy exposure findings remain separate.

New receiver regressions are part of the browser evaluation profile. The full 12-configuration tracking run completed
without test failures or errors; exposures, failed controls, and untested techniques remain separately reported.

Validation: 636 Python tests (8 capability skips); browser units with the corrected frame-scope regression;
79/79 broad Chrome checks; 56/56 Chrome receiver regressions; 4/4 real Chrome-to-native-store checks; UI interaction,
keyboard, failure-state and 390/1440 rendering checks. All 938 production regexes accepted by Chrome; all 16 declared
GA4 URL-delivery cases blocked with functional/signed controls unchanged. The downloadable companion contains no
owner-learned rules or private browsing data.

Coverage remains explicitly reduced for the reviewed `analytics_trace_id` parameter exception, which is preserved
globally. The package retains that receipt unchanged. Unsupported source syntax and publisher freshness remain
visible; CNAME source publication dates are not rewritten by packaging.

Install the Chrome zip from this release. Existing users replace files in the same folder and reload the extension;
settings and learned trackers remain. Mac local learning also needs the optional Settings connection after explicit
native-host registration. See [data flow and setup](privacy-data-flow.md) and [tested limits](browser-companion-limits.md).
