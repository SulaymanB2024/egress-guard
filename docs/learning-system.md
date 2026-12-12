# Learning system

## In plain terms

Block lists only know what someone already found. This system watches what actually happens on this Mac (which
names get looked up, which apps connect where, what each web page sends to whom), learns from that what is tracking,
advertising or dangerous, and turns what it learns into ordinary block lists and browser rules. It gets better every
day because every day adds evidence and labels, and every change is measured: how many days earlier than the public
lists it caught something, and whether anything broke.

Three rules keep it fast and safe:

1. **Learning happens in the background; enforcement stays a lookup.** Models never run while a page loads. Their output
   is a list of names or a browser rule, which costs the same as any list entry.
2. **Nothing is enforced on a model's say-so alone.** A new decision starts in shadow (logged, not applied), is promoted
   one step at a time, and is demoted automatically on any sign of breakage.
3. **Nothing leaves the Mac.** Observations, labels and models stay in the local store. No LLMs are used.

## The loop

```
 observe ──▶ store ──▶ label ──▶ learn ──▶ shadow ──▶ promote ──▶ enforce
    ▲                                                     │
    └──────────── breakage and undo signals ◀─────────────┘
```

| Step | What it is | Where |
| --- | --- | --- |
| Observe | Daily aggregates per layer, actor and host; never one row per request | DNS filter, proxy (`guard.py`), browser companion |
| Store | One SQLite file, WAL: `~/Library/Application Support/egress-guard/learn/learn.sqlite3` | `learn/store.py` |
| Label | Every label feed's additions and removals by date; user allows, undos and breakage as negatives | `learn/record_labels.py`, `feedback` table |
| Learn | Classical models (gradient-boosted trees, logistic regression) and explainable rules, trained offline | `learn/` |
| Shadow | Tier T0: would-block decisions logged and evaluated | `predictions` table |
| Promote | T1 strip cookies and parameters, T2 block third-party subresources, T3 DNS sinkhole (needs two independent signals) | `promotions` table, learned feeds |
| Enforce | Learned feeds compiled into the DNS block list, the proxy policy and the companion's rules | `learned-<layer>-<tier>.txt` |

## Learned feeds (the contract every layer reads)

`~/Library/Application Support/egress-guard/learn/feeds/learned-<layer>-<tier>.txt`, one host per line after `#` header
lines naming the model and time. Written only through `store.write_feed` (atomic replace). Every consumer ignores every
learned feed while `feeds/OFF` exists. Consumers: the DNS list builder reads `learned-dns-T3`; the proxy reads
`learned-proxy-*`; the companion build reads `learned-browser-T1` (strip) and `learned-browser-T2` (block).

## Promotion rule

A learned decision acts only when all of these hold. Each layer applies them in its own code (named below), and the tests
named there check them.

1. **Behaviour on this Mac.** The party, address or host was seen receiving an identifier or a beacon, or (DNS) contacted
   as a tracker, in this Mac's own traffic. A list label alone never promotes: lists train the models, but a decision also
   needs what this Mac saw.
2. **More than one site, and a real third party.** The companion learner needs three sites and the classifier two. Sites
   where the party is the page's own company (`learner.js` ENTITIES, including names under a company's domain such as
   csp.withgoogle.com) do not count. Scoped reporting-endpoint learning corroborates storage flow across three publishers, or across three distinct documents for a same-origin POST beacon with an analytics identity source. Every publisher earns its own shadow decision.
3. **Never learned.** These are never learned:
   - sign-in, payments, bot and fraud checks, consent tools and google.com (`learner.js` NEVER_LEARN, which the classifier reads);
   - the user's own sites: a site the user opened as the page itself on two different days in the last 30
     (`learner.js` `ownSite`, `browser_classifier.own_sites`). Its cookies inside other sites' pages are the user's own
     session, such as an assistant side panel, an embedded account or a sign-in. A party learned earlier is dropped the
     day the site becomes the user's own.
4. **Shadow first, one step at a time.** A decision starts at T0 (logged only). It moves up one tier after 7 days at its
   tier, provided it fired on at least one site in that time and there was no breakage signal (`tiers.js` `tick`).
   - T1 strips cookies and parameters, including a corroborated query field at a scoped reporting endpoint.
   - T2 blocks subresources. A reporting body-only decision requires two clean shadow weeks and evidence of a firing in the second week before it can block its exact endpoint and transport. Mixed-use observations veto that publisher’s body decision. See [the reporting endpoint ADR](architecture/learned-reporting-endpoints.md).
   - The classifier's addresses also wait 7 nights of predictions with no breakage feedback before they reach a feed
     (`browser_classifier.publish`).
   - The classifier's threshold is the lowest score with at least 95% out-of-fold list-label precision and 20 positives.
     With fewer than 20 positives above it, nothing is proposed.
   - DNS T3 needs the calibrated threshold plus a second, independent signal, and it holds popular, sensitive and
     user-allowed hosts (`domain_policy.py`).
5. **A tested way back down.**
   - One breakage signal on a site lifts the decision there and restarts its clock.
   - A second signal within 7 days demotes it everywhere.
   - The user's Allow ends it for good (`tiers.js`, `tests/browser/tiers.test.cjs`).
   - Switching off "Learn trackers from what sites send" in the popup stops every learned rule at once. Switching it on
     brings them back at their tiers (`policy.js` `compileLearned`, `tests/browser/chrome-adapter.test.cjs`).
   - `feeds/OFF` makes every consumer ignore every learned feed (`tests/browser/build.test.cjs`, `tests/test_learn_store.py`).

### What is enforced, and why (Dec 4, 2026)

Nothing yet, and that is correct for now: no shadow decision on this Mac meets the rule. The public lists already block
nearly every tracker the owner's browsing reaches. The unlisted hosts that received identifiers in the week to Dec 4 are
the owner's own services, sign-in, payments, bot checks and content: Google, OpenAI and ChatGPT, Stripe, auth0,
Cloudflare, PerimeterX, Google Fonts and image CDNs. What sat in shadow:

| Learner | In shadow on Dec 4 | Evidence | Why it is not promoted |
| --- | --- | --- | --- |
| Companion cross-site learner | `chatgpt.com` since Dec 3; `google.com` undone by the owner on Dec 3 | The owner's ChatGPT session cookie went with the side-panel requests on github.com, coinbase.com, youtube.com and google.com: 116 fires | It is the owner's own site. It would have started stripping its cookies on about Dec 10. It is now dropped by rule 3. Link decorations and first-party cookies: nothing learned. |
| URL classifier | No predictions on any night | AUC 0.85. The top 20 out-of-fold scores are all listed; precision falls to 0.90 by the top 30 | The threshold sits at the 20-positive line, so some nights it passes and others it does not. At any threshold, the unlisted candidates with evidence are bot checks (never learned), Google's CSP reports on Google's own pages (dropped by rule 2) and page content. |
| Domain risk model | 621 hosts at T0; 7 at or above the calibrated threshold 0.975 | Name, ASN and CNAME features | Five are popular (kwcdn.com, wix.com, bambuser and others). One is a consent host (condenastdigital.com) and one is a test name with no second signal. The single T3 host (Dec 1) was dropped when a list added it. |
| Proxy app telemetry | Two proposals since Dec 1: `ephemeralcounters.api.roblox.com` (RobloxPlayer) and `logging.googleapis.com` (language_server) | The name says telemetry, and the lists already block Roblox's other telemetry hosts | Neither app has been seen since Dec 1. The proxy promotes only through `learn.py block HOST`. |

Decisions become enforceable when the evidence appears, with no change to the bar. The nightly republishes the feeds
every night. The companion promotes on its own alarm.

## Performance budget

Measured Dec 1, 2026 on the live proxy: a connection decision takes about 0.06 ms (p50) and at most about 1 ms (p99),
at 4% CPU. Every change must keep p99 at or under 1 ms, add under 1 point of CPU, and leave page loads unchanged within
noise. Learned feeds are sets and DNR rules; regex rules are not used for learned entries (the companion's regex budget
is 938 of 1000 on Dec 4, 2026).

## Measurement

The weekly report answers four questions: what did we block that no list had (and how many days before the lists
added it); what is still getting through (unlisted hosts receiving identifiers); what broke (feedback signals); and what
did it cost (latency, CPU). Lead time is measured by backtest: train on the lists as of date D with point-in-time
features, score the domains the lists added after D, and record how many days earlier the score crossed the threshold.
Baselines to beat: the union of lists, "newly registered under 14 days", and same-owner siblings. Lists as labels are
circular (they teach a model to copy the lists), so promotion also requires behavioural evidence from this Mac.
The label history, benign set, backtest harness (`learn/backtest.py`), baselines and weekly metrics are described in
[learning-evaluation.md](learning-evaluation.md).

## Workstreams

| Workstream | Builds | Owns |
| --- | --- | --- |
| Labels and evaluation | Daily label history, backfill from public list history, benign set (Tranco), backtest harness, weekly metrics ([details](learning-evaluation.md)) | `learn/store.py`, `learn/record_labels.py`, `learn/labels.py`, `learn/history.py`, `learn/benign.py`, `learn/backtest.py`, `learn/metrics.py`, `learn/names.py` |
| Domain risk and malware early warning ([design](learning-domain.md)) | Lexical, registration-age (NRD), DGA, look-alike (dnstwist permutations plus Unicode confusables) and infrastructure (IP, ASN, CNAME) features; calibrated model; DNS learned feed | `learn/domain*`, DNS builder integration |
| Browser intelligence | Companion telemetry to the store, shadow/tiers/demotion in the extension, learned link-decoration stripping (PURL), offline URL classifier compiled to rules (AdFlush, URL-only), first-party tracking-cookie stripping (CookieGraph-lite) | `browser/` |
| App telemetry (proxy) | Per-app connection features, explainable rules, proxy learned feed | live `guard.py` |

Already in place: cross-site tracker learning in the companion (`browser/core/learner.js`), consent rejection with
read-back, email click-tracker handling, and CNAME-target matching in the DNS filter.

Browser intelligence: the companion optionally sends per-site aggregates and feedback over a registered local native pipe
(`browser/core/telemetry.js`), runs every learned decision through shadow, T1 and T2 with per-site and global demotion
(`browser/core/tiers.js`), learns link decorations (`browser/core/decorations.js`) and first-party tracking cookies
(`browser/core/fp-cookies.js`), and enforces the offline URL classifier's addresses (`learn/browser_classifier.py`, uv
environment `learn/browser`) through the off-by-default `learned-browser-T1/T2` rulesets. The learned-browser feeds hold a
host or an exact host/path per line. Page-load cost is measured by `tests/browser/learner-perf.mjs`.

The browser keeps structural path types and observation counts for the local day each request occurred.
It detaches the current batch before native delivery, so a slow or failed call leaves newer observations alone.
Turning learning off clears pending batches and cancels the remaining steps of any older flush.
The receiver, its validation, and transaction are in `learn/ingest.py` and `src/egress_guard/learning_host.py`.
It is separate from the read-only receipt host. There is no HTTP fallback; missing native registration or permission
leaves browser learning local. See [privacy data flow](privacy-data-flow.md) for setup, retention, path redaction, and
the optional external DNS enrichment policy.

## Research basis

See [learning-research-2026-12.md](learning-research-2026-12.md): the 2026 SoK on tracker detection, PURL (USENIX
Security 2024), AdFlush, CookieGraph (CCS 2023), TrackerSift (IMC 2021), Duumviri (NDSS 2025), DarkDNS (IMC 2024),
Blocklist-Forecast (RAID 2024) and others, with licenses of every label source.
