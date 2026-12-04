# Egress Guard — product and fingerprint lab

Latest direction (December 3): privacy first—tracker tracing, ad blocking and fingerprinting evaluation. Malware/cybersecurity expansion is out of this increment. The previous UI is a rejected draft, not design authority.

## Product contract

The main surface is an investigation workspace: saved scope → destination list → persistent evidence and scoped action. Monitor opens first. Protection resolves coverage issues. Rules supports review/undo. Diagnostics contains fingerprint evaluations and learning details. Counts describe actual source/window; an empty recent sample cannot erase an older selected destination. Current policy and historical decisions remain separate.

Native Mac: restrained material sidebar, small toolbar/status, searchable center list, right inspector. No giant opening counters, walls diagram, or ML funnel. Desktop browser follows the same object hierarchy; phone opens selected detail as a full-width panel with a return path. Keep confirmation, loading, rollback and unavailable states explicit.

## References inspected

| Reference | Official screenshot | Take | Avoid |
|---|---|---|---|
| [Proxyman](https://proxyman.com/) | https://assets.proxyman.com/images/proxyman_dashboard_v6_dark.webp | Scope/sidebar, dense aligned rows, simultaneous inspector | Decrypted payloads/byte statistics our sources do not provide; saturated selection |
| [Little Snitch](https://help.obdev.at/littlesnitch6/lsm-overview) | https://help.obdev.at/littlesnitch6/images/lsm-overview@2x.png | Visible selection, connection hierarchy and contextual detail | Decorative map; claiming every app is observed |
| [HTTP Toolkit](https://httptoolkit.com/) | https://httptoolkit.com/images/product/http-toolkit-assets/explore-light-opt-1920.WEBP | Filters and selected evidence coexist; actions stay attached to an object | Showing HTTP bodies when TLS stays encrypted |
| [Portmaster](https://safing.io/) | https://safing.io/assets/img/page-specific/portmaster/monitor-network-activity.png | Recorded reason and applied rule beside the connection | Excess filters, neon accents and unexplained network noise |

Local inspected copies: `local-data/design-research-20261203/` (not redistributed). Native lane additionally inspected Tailscale and AdGuard references and records their source in app/DESIGN_REFERENCES.md.

## Engineering decisions

- Apply information hiding: observation readers own source schemas, the local-control client owns authentication, views own presentation, the fingerprint registry owns probe execution. Keep the interfaces small rather than exposing SQLite or HTTP mechanics to every view.
- Preserve one implementation of each probe/parser. A native runner and a browser fixture consume the same registry. Evaluation code is never injected into normal browsing.
- Enforce explicit budgets: read-only bounded queries; bounded replies/timeouts; bounded probe concurrency; per-probe timings. Measure actual browser receiver delivery and false-positive functional twins, not rule-match counts alone.
- Keep raw fingerprint values transient. Reports use per-run keyed digests and contain version, context, controls and provenance. Persistence/linkability, availability, variation and prototype anomalies are distinct results. One Mac cannot establish population uniqueness.
- Test small behavioral boundaries first, then native runtime/receiver tests for browser semantics, and visible user flows. A passing modeled API test cannot establish native behavior.

Sources: John Ousterhout, [A Philosophy of Software Design](https://web.stanford.edu/~ouster/cgi-bin/book.php), author-provided second-edition extract; Titus Winters et al., [Software Engineering at Google, chapter 1](https://abseil.io/resources/swe-book/html/ch01.html) and [Testing Overview](https://abseil.io/resources/swe-book/html/ch11.html); current [Chrome DNR documentation](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest). These are applied design choices, not a claim to have read every chapter of the books.

## File ownership and Claude handoff

| Owner | Files / next deliverable |
|---|---|
| Codex root | `macos/control-center/dashboard*`, packaged bounded observation reader, web workspace, integration/build/release |
| Codex native UI lane | private DNS `app/Sources/EgressGuard/*`, AppModel, snapshots and UI design log |
| Codex native transport lane | NEW private DNS `app/Sources/EGCore/ControlCenter.swift`, independent transport tests; tracker-evasion runtime candidate in `runtime/` |
| Codex fingerprint lane | `browser/page-gpc.js`, `browser/core/tracking-protocols.js`, modular `tests/browser/fingerprint/`, native privacy challenges and lab reports |
| Claude fingerprint/tracking session | `lab/` collectors and tracking journeys; preserve the named lane in `docs/roadmap.md`. Codex does not edit these files. |
| Claude product session | Companion onboarding, popup and background decomposition; current main changes are integrated. Codex does not edit those surfaces. |

Coordination update: main now includes the Claude roadmap and first review. Codex has built a versioned, bounded probe registry under `tests/browser/fingerprint/` in parallel with the newly visible Claude `lab/` collectors. Keep both writer areas intact. Converge through one registry/adapter contract: collectors return permissionless measurements; the registry owns budgets, realms, keyed redaction and comparisons; the tracking runner owns receiver-confirmed journeys. Do not create another overlapping runner. Claude can contribute disjoint probes or review the registry; Codex owns `evaluations.py` report registration, `evaluation_status.py` and deployment. Root is the build/release owner for this increment. No new recurring job is authorized by this handoff.
