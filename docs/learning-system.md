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

## Performance budget

Measured Dec 1, 2026 on the live proxy: a connection decision takes about 0.06 ms (p50) and at most about 1 ms (p99),
at 4% CPU. Every change must keep p99 at or under 1 ms, add under 1 point of CPU, and leave page loads unchanged within
noise. Learned feeds are sets and DNR rules; regex rules are not used for learned entries (the companion's regex budget
is 921 of 1000).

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
| App telemetry (proxy) | Per-app connection features, explainable rules, proxy learned feed, the companion telemetry endpoint | live `guard.py` |

Already in place: cross-site tracker learning in the companion (`browser/core/learner.js`), consent rejection with
read-back, email click-tracker handling, and CNAME-target matching in the DNS filter.

Browser intelligence (Dec 1, 2026): the companion reports per-site aggregates and feedback to `/learn`
(`browser/core/telemetry.js`), runs every learned decision through shadow, T1 and T2 with per-site and global demotion
(`browser/core/tiers.js`), learns link decorations (`browser/core/decorations.js`) and first-party tracking cookies
(`browser/core/fp-cookies.js`), and enforces the offline URL classifier's addresses (`learn/browser_classifier.py`, uv
environment `learn/browser`) through the off-by-default `learned-browser-T1/T2` rulesets. The learned-browser feeds hold a
host or an exact host/path per line. Page-load cost is measured by `tests/browser/learner-perf.mjs`.

## Research basis

See [learning-research-2026-12.md](learning-research-2026-12.md): the 2026 SoK on tracker detection, PURL (USENIX
Security 2024), AdFlush, CookieGraph (CCS 2023), TrackerSift (IMC 2021), Duumviri (NDSS 2025), DarkDNS (IMC 2024),
Blocklist-Forecast (RAID 2024) and others, with licenses of every label source.
