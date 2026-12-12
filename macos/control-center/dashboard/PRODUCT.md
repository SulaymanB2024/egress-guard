# Egress Guard local workspace

Egress Guard helps a person understand and control ad and tracker destinations on their Mac. Monitor opens first. It shows a searchable destination list beside the selected destination's evidence, with a full-width inspector and a return path on phone.

| Surface | Decision | Content |
| --- | --- | --- |
| Monitor | What was recorded, what passed, and what should I inspect? | All, Passed, Blocked and Review. Current saved policy remains separate from historical counts. Selection survives sample eviction and refreshes independently. |
| Protection | Which layers cover this Mac, and what needs repair? | Companion, proxy and DNS state; list freshness and resource measurements. Older Mac diagnostics stay under disclosures. |
| Rules | What would happen now, and can I reverse my change? | Exact-host temporary allows, domain/subdomain manual blocks, confirmation, expiry and removal. |
| Diagnostics | What can websites still learn, and are the defenses improving? | Versioned fingerprint probes, contexts, persistence across sites and fresh profiles, timing, and explicit unsupported/error states. Privacy delivery controls and the learning pipeline are disclosures. |
| History | What reason accompanied an older recorded decision? | The existing recent decision and tracker-owner views, retaining source and time precision. |

- Recent rows are a capped sample. Reference matches can add destinations from the selected recording period. The inspector reads the selected host's retained 24-hour ledger independently.
- Review ranks visible tracker-reference matches by the number of passed proxy decisions. Its 1-hour, 24-hour and 7-day selector is shared with Traffic summaries. Host and owner searches narrow the list. A row's recent activity records can overlap its tracker decisions, so the two counts remain separate.
- The selected period and the independent 24-hour inspector can differ. The list identifies missing or stale references, incomplete recording and omitted matches. No estimated counts are substituted for unavailable records.
- Unknown counts stay unknown. A day-only record shows a date; a recording window does not become an exact connection timestamp. Recorded apps appear only when the source identifies them.
- Saved policy says what the proxy would do now. A passed hostname decision does not reveal encrypted content. Reference ownership is classification evidence, not proof of identity transfer.
- The fingerprint lab runs locally in disposable browser profiles and stays outside normal browsing. Reports expose bounded metadata rather than raw fingerprints. Per-profile results retain their own run date, source and artifact.
- One Mac can measure repeatability and consistency, not population uniqueness. Stable signals, incomplete experiments, unsupported APIs and tested invariants are distinct findings.
- Actions use the existing authenticated controller and explicit confirmation. Refresh, failure, unavailable, expiry and undo are visible states. The UI never implements its own policy engine.

The shared design tokens supply paper, ink, system typography and restrained state color. Reference research and engineering sources are recorded in `docs/collaboration/PRODUCT_AND_LAB.md`. Every release is checked at 390px and 1440px, and the native Mac app receives its own rendered review.
