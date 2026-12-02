# Domain risk learner

## In plain terms

Every night this looks at the host names this Mac contacted that no block list names yet, scores each one for
"tracker or ad" and for "malware or phishing", and writes the few it is most sure about into a small learned DNS
list. The DNS filter reads that list like any other tracker list, so a learned name costs one more set entry, never a
model call. A name only gets there when the score clears a bar set for 99% precision on held-out data **and** a
second, independent piece of evidence agrees. Sign-in, payment, update, certificate and fraud-check hosts never do.
Creating `feeds/OFF` in the learning folder switches it off on the next list build.

## Pipeline

| Step | Module | What it does |
| --- | --- | --- |
| Hosts | `learn/domain_sources.py` | Copies the guard ledger with SQLite's backup API (live reads hit its locks), reads the DNS filter's blocked-name logs and the shared store's `observations`; keeps each host's first sighting in its own cache so first-seen stays point-in-time after the ledger prunes. |
| Labels | `learn/domain_sources.py` | Which label feeds list each host (suffix match; exact for CNAME alias lists), as of today or any past date from the store's label history; what the DNS filter's compiled lists block and allow. |
| Reference data | `learn/domain_sources.py` | HaGeZi NRD as dated daily snapshots (domains entering the 7-day list, with their registration window; the first run seeds 35 days), Tranco top 1M, iptoasn ip2asn. Conditional downloads, last good copy kept. |
| Resolution | `learn/domain_infra.py` | One cached, rate-limited batch a night (DoH to Cloudflare, an upstream the DNS filter already uses; one kept-alive connection per worker): addresses and CNAME chain, re-resolved after 7 days. Listed names get real answers this way, so every host's features come from one resolver. |
| Features | `learn/domain_features.py` | Point-in-time rows (below). |
| Model | `learn/domain_model.py` | Runs in `learn/env` (uv; numpy, scikit-learn, LightGBM), never in the shipped package. |
| Policy | `learn/domain_policy.py` | T0 shadow predictions, T3 promotions, the learned feed. |
| Nightly | `learn/domain_nightly.py` | The `learn.nightly` step that runs all of the above and records metrics. |

## Features

All features are computed from what was knowable when the host was first seen (or from the name alone).

- **Lexical**: length, labels, subdomain depth, digit and hyphen ratios, entropy, longest consonant run, hex and
  UUID-like labels, telemetry and ad words per label (`metrics`, `collect`, `pixel`, `events`, `ecs`, `tracing`,
  `ads`, `bid`, ...), and a character 3–5-gram logistic-regression name score (stacked, cross-fitted).
- **Registration age**: days between the registration window in the NRD snapshots and this Mac's first sighting.
- **DGA-likeness**: a bigram model of ordinary registrable labels (Tranco top 100k) and HaGeZi's DGA flag. Weak by
  design: character models fail on dictionary DGAs.
- **Look-alikes**: typo permutations written from dnstwist's fuzzer list, UTS #39 confusable skeletons, brand plus
  lure word, and a brand's whole name inside the subdomain, against the registrable domains this Mac uses most and
  the banks and payment services it uses. The brand set is computed locally at run time and never written to the
  repository.
- **Infrastructure**: address count, CNAME depth, cross-owner CNAME, a CNAME hop that a list names, and, per head,
  the share of listed neighbours through a shared address, /24 (/48), ASN or CNAME-target owner, leaving out the
  host's own registrable domain (Blocklist-Forecast, reduced to one Mac's view).
- **Same-owner siblings**: share of other hosts under the same registrable domain that a list names by an entry that
  does not also cover this host.
- **Popularity**: Tranco rank of the registrable domain.

Behaviour (sites, processes, beacon-type traffic) is deliberately **not** a model input. Listed hosts are blocked, so
how they behave on this Mac reflects the blocking, not the host; a model would learn the blocking. Behaviour is used
as the policy's second signal instead, which also keeps that signal independent of the score.

## Model

Two heads, each a LightGBM model over the features plus the stacked name score. The tracker/ad head trains on this
Mac's hosts. The malware/phishing head adds a weekly sample of 6,000 list-only names (half also newly registered),
because this Mac has met only a few dozen listed malware hosts. Every score is cross-fitted with folds grouped by
registrable domain, so no host is scored by a model that saw it or its siblings, and an isotonic fit on those
held-out scores makes a threshold mean a precision. Lists as labels are circular (positive-unlabelled data): an
unlisted host above the threshold counts as a false positive when the threshold is chosen, which makes the bar
conservative.

## Promotion policy

- T0 (shadow): every candidate with calibrated score ≥ 0.10 is written to `predictions`, per head, once a night.
- T3 (DNS): score ≥ the head's threshold (precision ≥ 0.99 on held-out scores, at least 20 listed hosts above it)
  **and** one second signal: behaviour (third-party on 3+ sites, or beacon-type traffic), infrastructure (a CNAME hop
  the lists name, or addresses shared mostly with listed hosts on small infrastructure), or NRD plus look-alike.
- Never: sign-in, payment, OS-update, certificate and fraud-check hosts; the registrable domains this Mac uses most
  and its banks; Tranco top 10k; anything allowed, excepted, demoted or with user feedback.
- At most 100 new hosts a night. A promoted host stays while its score is at least 80% of the threshold and is
  demoted when it drops, gets listed, allowed or any feedback.
- The first promotion waits for a person: `python3 -m learn.domain_policy ... --dry-run`, review, then `--approve`.

The DNS builder (`egress-guard-dns/build_lists.py`) reads `learned-dns-T3.txt` as its own tracker-tier source, so
the allow list, temporary exceptions and the tracker pause all win over it, and `feeds/OFF` (or `--no-learned`)
removes it on the next build.

## Running it

```bash
python3 -B -m learn.domain_nightly                      # what the nightly job runs
python3 -B -m learn.domain_nightly --evaluate 2026-11-20  # plus the time-split evaluation
uv run --project learn/env python -B -m unittest tests.test_learn_domain_model
```

## Results

Filled in by the first evaluation; see the latest `model-<date>/evaluate-<cutoff>.json` in the learning folder.
