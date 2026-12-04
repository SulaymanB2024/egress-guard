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
| Hosts | `learn/domain_sources.py` | Copies the guard ledger with SQLite's backup API (live reads hit its locks), reads the DNS filter's blocked-name logs and the shared store's `observations`; keeps each host's first sighting and a private-destination exclusion flag after the input records prune. |
| Labels | `learn/domain_sources.py` | Which label feeds list each host (suffix match; exact for CNAME alias lists), as of today or any past date from the store's label history; what the DNS filter's compiled lists block and allow. |
| Reference data | `learn/domain_sources.py` | HaGeZi NRD as dated daily snapshots (domains entering the 7-day list, with their registration window; the first run seeds 35 days), Tranco top 1M, iptoasn ip2asn. Conditional downloads, last good copy kept. |
| Resolution | `learn/domain_infra.py` | External enrichment is off by default. A local policy may authorize exact public hostnames and a chosen HTTPS DoH resolver. Internal namespaces and locally known private destinations are excluded before lookup. Eligible answers and CNAME chains are cached for 7 days. |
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
python3 -B -m learn.domain_nightly                      # local learning; external hostname enrichment defaults off
python3 -B -m learn.domain_nightly --no-enrichment       # override even an enabled enrichment policy
python3 -B -m learn.domain_nightly --no-network          # also skip public reference-data downloads
python3 -B -m learn.domain_nightly --evaluate 2026-11-20  # plus the time-split evaluation
uv run --project learn/env python -B -m unittest tests.test_learn_domain_model
```

### Optional external DNS enrichment

Local feature generation, cached infrastructure, model scoring and policy checks continue while enrichment is off.
Reference-list downloads do not contain the collected hostnames; `--no-network` also disables those downloads.
To opt in, create `domain/enrichment.json` under the learning folder (`$EGRESS_LEARN_DB`'s directory, otherwise
`~/Library/Application Support/egress-guard/learn`). A different file can be selected with `--enrichment-config PATH`:

```json
{
  "enabled": true,
  "resolver_url": "https://resolver.example.net/dns-query",
  "allow_hosts": ["public-tracker.example.net"],
  "exclude_suffixes": ["company.example.net", "private-services.example.org"]
}
```

Replace the example resolver and hostname with services you intend to use and disclose. Each `allow_hosts` entry
permits that exact hostname to be sent to the selected resolver; it does not authorize subdomains, siblings, or CNAME
targets as new queries. An unknown name remains excluded until explicitly authorized. A public suffix, blocklist label
or cached public IP is insufficient to decide whether a split-DNS name is private. Cloudflare is the resolver default
only when enrichment is explicitly enabled; a custom resolver's failure never falls back to Cloudflare.

Exclusions override consent: single-label names, IP literals, internal namespace labels (`local`, `internal`,
`intranet`, `corp`, `lan`, `home`, `private`, `localhost`, `localdomain`), special-use suffixes, and configured corporate
suffixes are never queried. A non-public destination address from cached infrastructure or local source evidence also
prevents lookup. Local evidence consumes optional ledger columns or observation-feature keys `resolved_ip`,
`resolved_ips`, `destination_ip`, `destination_ips`, and `server_ip`; older collectors may provide none. The exclusion
flag persists locally after source retention, without storing another copy of those addresses. No system DNS lookup
is used to test eligibility, because that could itself disclose the name. Exact permission remains necessary when
private destination evidence is unavailable. Invalid or unreadable policy disables enrichment while local learning
continues. Set `"enabled": false` or use `--no-enrichment` to stop these disclosures.

## Results (December 1, 2026)

Recall is at a fixed false-positive rate (FPR); "listed" means listed by the feeds as recorded in the store.

**Time split on this Mac's hosts** (train: first seen before Nov 20, 28,348 rows incl. the malware sample; test: the
32,122 hosts the guard ledger first saw on or after Nov 20; neighbour and sibling labels from training hosts only):

| Head | Positives | Recall @ 0.1% FPR | Recall @ 1% FPR | Name model only (0.1% / 1%) | NRD < 14 days | Same-owner siblings |
| --- | --- | --- | --- | --- | --- | --- |
| Tracker/ad | 353 | 32.9% | 51.6% | 15.9% / 39.4% | 0.3% at 0.09% FPR | 12.7% at 7.3% FPR |
| Malware/phishing | 35 | 42.9% | 62.9% | 20.0% / 51.4% | 14.3% at 0.07% FPR | 0% |

At the tracker threshold chosen on the training side (0.953), the test set gave 94% precision at 23% recall
(86 flagged, 0.016% FPR). Against the union of the other lists, per target list on the same test hosts:

| Target list | New positives | Only this list | Union of other lists | Model at the same FPR | Model on this-list-only names |
| --- | --- | --- | --- | --- | --- |
| HaGeZi Pro++ | 293 | 102 | 65% at 0.26% FPR | 39% | 39% |
| EasyPrivacy | 155 | 13 | 92% at 0.69% FPR | 50% | 54% |
| HaGeZi TIF (malware) | 33 | 21 | 36% at 1.1% FPR | 61% | 71% |

The lists overlap heavily on trackers, so the model does not replace them there; it adds names a single list has and
the others miss, and on new malware hosts it beats the union of the other lists.

**Lead time on list history** (the labels workstream's harness, `learn/backtest.py` on its branch; name-level part
of the model only, since its test domains were never seen here; 90-day horizon, 1% FPR on the stable-Tranco benign
set; leads are upper bounds because a name counts as visible from the date it is scored):

| Target | New names | Model recall | Reference n-gram NB | Union of other lists | Siblings | Model lead (median / conservative) | Other lists' lead |
| --- | --- | --- | --- | --- | --- | --- | --- |
| EasyPrivacy (8 dates) | 2,837 | 53.1% | 40.3% | 43.4% | 1.3% | 61 / 31 days | 30 days |
| HaGeZi Pro++ (6 dates) | 179,833 | 42.7% | 35.7% | 74.8% | 1.2% | 68 / 43 days | 19 days |

On owners no list had before, the model caught 47.6% (EasyPrivacy) and 40.0% (Pro++). **On this Mac's own hosts** the
lists added only 3 new names between Nov 16 and Dec 1 (EasyPrivacy, EasyList and a Nov 15 HaGeZi Pro copy); the model
caught none of them at 1% FPR, too few to measure. Lead time on this Mac's traffic accrues from now on: every night's
T0 scores are kept, and `domain_<head>_median_lead_days` is recorded once lists add names the model flagged.

**Policy outcome on the first run:** the tracker threshold for 99% held-out precision was 0.981 (742 listed hosts and
3 unlisted above it); the malware head reached no 99% threshold, so it promotes nothing yet. 835 candidates were
shadowed (T0), one passed every gate and was promoted after a hand check (an ad-exchange tag host whose CNAME chain
already ended at a listed name). Behaviour evidence (sites, beacons) starts once the browser and proxy layers write
observations, which is where most second signals are expected to come from.

**DNS filter cost** (local resolver, 3,000 queries per class, two on/off cycles back to back under the same load):
blocked names p50 64–71 µs with the learned feed vs 71–72 µs without, cached normal names 72–80 vs 78–79 µs, i.e.
unchanged within noise. The learned name itself answered in 65–70 µs from its own entry instead of 31–71 ms through an
upstream CNAME check. The kill switch (`feeds/OFF`) republished the list
without the learned names in 53 s with the list agent idle and within one agent run (about 3 minutes) when it landed
mid-run.
