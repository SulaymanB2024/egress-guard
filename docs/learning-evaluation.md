# Learning system: labels and evaluation

How any model in the learning system is measured: **in days, how far ahead of the public block lists is it, at what false-positive rate?**
Everything here lives in `learn/` and reads or writes the one local store (`learn/store.py`). Standard library only; no numpy or
pandas is needed, so there is no extra environment to maintain. If a model workstream needs numpy, scikit-learn or LightGBM, keep it in
a `uv`-managed environment outside the shipped package (`uv venv ~/.venvs/egress-learn`, `uv pip install ...`) and call the harness
from there; the harness itself imports nothing outside the standard library.

## Label history

| Source | What it is | How it is dated |
| --- | --- | --- |
| live feeds (`oisd-big`, `easyprivacy`, `hagezi-tif-full`, ...) | what each feed carries, recorded nightly by `learn.record_labels` | to the day, from the day recording began (Dec 1, 2026) |
| `hist:easyprivacy`, `hist:easylist` | EasyList / EasyPrivacy host rules (`\|\|host^`, with `$third-party` or `$important`) from github.com/easylist/easylist git history | monthly snapshots for 24 months, weekly for the last 26 weeks; the repository at each date |
| `hist:easyprivacy-allow`, `hist:easylist-allow` | whole-host exception rules (`@@\|\|host^`), kind `benign`: hard negatives | same snapshots |
| `hist:hagezi-pro.plus`, `hist:hagezi-tif`, `hist:hagezi-popupads` | HaGeZi `wildcard/*-onlydomains.txt` | **Internet Archive captures** of the upstream raw files (about one per month, up to 70 days apart), plus today's file |

**HaGeZi has no git history to backfill from.** `hagezi/dns-blocklists` is squashed regularly (two commits, the oldest from Dec 1, 2026,
and the forks checked keep about 20), so the "monthly snapshots from git" the plan assumed do not exist. The Wayback Machine holds
captures of the same raw files, which is what `learn.history` uses. Consequence: a HaGeZi add is dated only to the gap between two captures.
Every lead time is therefore reported twice (below), and the easylist sources, which have exact history, carry the weight where the dates matter.

Backfill: `python3 -B -m learn.history backfill` (resumable, sparse single-file fetches, one writer, feeds in sequence), `python3 -B -m learn.history status`.
The first snapshot of a source is its baseline (no lead is claimed on what was already listed); `list_snapshots` records every snapshot date.
`hist:` sources never mix with live feeds.

**Storage.** Backfilled history is kept as snapshots plus diffs *derived from them*, never as database rows: each feed is
`snapshots/hist/<feed>/<date>.txt.gz` (255 MB for all seven feeds and 24 months), and the label reader takes membership from the newest snapshot on or before a date and adds
and removes from the difference of consecutive snapshots. (The first version wrote one row per add or remove; HaGeZi's lists swap millions of names between captures, so that
reached 14.9 M rows, a 2.7 GB database and a 10 GB write-ahead log. `python3 -B -m learn.history migrate` converted it: the live database is now about 3 MB.) Safety rails:
`journal_size_limit` (256 MB) on every connection, `record_snapshot` commits in 50k-row chunks, `learn.history backfill` refuses to start with under `--min-free-gb` (30) free
and writes from one process only, and backtests and reports read through `store.connect_readonly()` (read-only, autocommit, so they never pin the write-ahead log).
A backtest on `hist:hagezi-tif` peaks at about 2.4 GB of memory.

Read it through `learn.labels.Labels`: `membership(source, as_of)`, `index(domains, sources).listed(domain, as_of)`,
`adds(sources, start, end)` (each with the snapshot before it, a lower bound on the real date), `hard_negatives(as_of)`, `benign()`.
A date before a source's baseline is unknown, not "unlisted".

## Benign set

`python3 -B -m learn.benign build`: domains in the Tranco top 100,000 (tranco-list.eu) in **all of the last 12 monthly lists**, minus any domain
that any source we hold has ever listed, or whose parent has been listed. Domains with listed hosts underneath (an owner that also runs
trackers) stay, marked `mixed`. The Tranco list IDs and counts are in `datasets` (name `tranco-stable`). Popular domains are an easy negative class, so a
false-positive rate measured on them is a floor; the backtest also reports the flag rate on the hard negatives (names lists removed or excepted).

## Backtest

```python
from learn import backtest

class MyScorer:
    name = "domain-gbm@1"
    def fit(self, train):                 # optional; called once per date D. train.positives, train.benign, train.hard_negatives, train.as_of
        ...
    def __call__(self, domain, as_of):    # score >= 0, higher = more likely listed; use only what existed on as_of
        ...

result = backtest.run({"mine": MyScorer()}, target=["hist:hagezi-pro.plus"], horizon=90, fpr=0.01)
print(backtest.format_report(result)); backtest.save(result)
```

Command line (baselines only): `python3 -B -m learn.backtest --target hist:hagezi-pro.plus --save`.

For each date D: train on labels as of D; the test set is the domains the target lists **add in (D, D+90 days]** that were not listed on D
(bulk imports, snapshots that grew a list by more than 25%, are excluded). Splits are by time, and by owner (registrable domain) for the benign train and
test halves. The scorer is called on a weekly grid D, D+7, ...; a domain is **flagged** the first time its score exceeds a threshold set on the held-out benign
half so that at most `fpr` of benign domains are ever flagged anywhere on the grid. Reported per date and pooled:

- `recall` at that FPR, per domain and per owner (`owner_recall`, one count per registrable domain), and for **new owners** (`novel_owner`: no host of that owner was ever on the target lists before D, which a sibling rule cannot reach);
- `lead_days` (median, p10, p90): listing date minus first flag date, using the first snapshot that holds the domain, an upper bound on its add date;
- `lead_days_conservative` and `recall_conservative`: counted only when the flag came before the snapshot *before* that one, a lower bound. Quote this pair where snapshots are far apart (the recall can be much lower than the plain recall; the median is over fewer, earlier flags);
- `hard_negative_flag_rate`: how often the model flags `excepted` names (allowlist rules, few) and `retracted` names (listed on D, removed from a tracker/ad list by D+90; removals from threat feeds are expiry, not evidence of benign, so they are left out of hard negatives unless `removal_kinds` asks for them).

Baselines, scored the same way on the same domains: `union_of_other_lists` (listed by any non-target list on that date; a listing counts from just after the snapshot *before* the one that shows it, so the baseline gets the benefit of the doubt when the other lists are coarsely dated), `same_owner_siblings`
(count of listed hosts under the same registrable domain on D) and `newly_registered_14d` (registered within 14 days; needs a table
`registrations(domain, registered)` of ISO dates keyed by registrable domain, otherwise it is reported as unavailable). A model has earned a promotion
only if it beats these at the same FPR, on `novel_owner` as well as overall, and behavioural evidence from this Mac agrees (lists as labels are circular).

### Baseline numbers (Dec 1, 2026)

`python3 -B -m learn.backtest --target <list> --every <days> --lexical --save --max-test 20000 --max-benign 10000`; horizon 90 days, 1% false positives on 10,000 held-out
Tranco-stable domains, weekly scoring grid. Dates overlap (a 90-day window every 30 to 90 days), so counts are domain-windows, not distinct domains. "Cons." is the conservative pair.

| Target (dates) | Scorer | Recall | Cons. recall | Lead median / p10 | Cons. lead median / p10 |
| --- | --- | --- | --- | --- | --- |
| `hist:easylist` + `hist:easyprivacy` (22 dates, weekly snapshots, 290,361 new) | union of other lists | 67.6% | 35.2% | 31 / 10 days | 21 / 3 |
| | same-owner siblings | 0.1% | 0.0% | 59 / 30 | 31 / 28 |
| | `lexical_nb` (reference, lead is an upper bound) | 41.7% | 30.5% | 59 / 28 | 35 / 21 |
| `hist:hagezi-pro.plus` (8 dates, 145,741 new) | union of other lists | 75.8% | 23.2% | 21 / 5 | 20 / 3 |
| | same-owner siblings | 1.6% | 1.2% | 32 / 2 | 32 / 6 |
| | `lexical_nb` | 35.1% | 25.9% | 43 / 12 | 38 / 6 |
| `hist:hagezi-tif` (7 dates, 120,000 new) | union of other lists | 19.9% | 5.6% | 30 / 9 | 26 / 5 |
| | same-owner siblings | 2.5% | 2.1% | 38 / 9 | 34 / 9 |
| | `lexical_nb` | 26.6% | 18.7% | 38 / 4 | 30 / 4 |

What it says: the lists already lead each other (a median of three to four weeks, and most new ad and tracker names were on another list first), so a model's value is the
share that **no other list has yet**; almost every new name is a new owner (siblings catch under 3%), so same-owner rules are no answer. A name-shape model alone reaches
about 27 to 42% recall at 1% false positives, which is the floor richer features (registration age, infrastructure, behaviour) have to beat. `newly_registered_14d` is not
measured yet: it needs the `registrations` table. The HaGeZi rows are dated by Wayback captures (median gap 23 days, up to 145), so quote the conservative columns for them.

## Identifier detector

`learn/idcrawl/crawl.mjs` labels every value a page sends by behaviour (persistent: the same on a revisit, different in a
second profile; constant; ephemeral). `python -m learn.id_model --test RUN` trains on the other runs and reports on RUN;
`--write` refits on every run and writes the model into `browser/core/id-model.js`. Folds are grouped by receiving party.
A surface ships with the model only when, at the hand rules' recall, it beats their precision in cross-validation and on
a held-out crawl, and per party it marks no fewer real trackers. Baseline, Dec 4 (query values, held-out crawl): rules
P 0.08 / R 0.69, model P 0.30 / R 0.61. Cookies and body values keep the rules. `learn.id_nightly` records both every
night as `idmodel.*`.

## Weekly metrics and the report

`learn.metrics` (nightly, after `learn.record_labels`, see `learn/nightly.py`) writes rolling seven-day numbers into the `metrics` table and renders
`~/Library/Application Support/egress-guard/learn/report.html` (self-contained, no scripts, no network):

| Metric | Meaning |
| --- | --- |
| `weekly.unlisted_identifier_hosts`, `.._requests` | hosts no current list covers that received requests carrying an identifier (from `observations`; features under `cookie_id`, `ids`, `id_params`, `identifiers`, `shared_id`, `uid`, `id_*` or `*_id`) |
| `weekly.blocks.<layer>`, `weekly.requests.<layer>` | blocked and total requests by layer |
| `weekly.feedback.<signal>` | breakage and user signals |
| `weekly.promoted.*` | promoted hosts, how many lists added later, already listed (no lead claimed), median lead days |
| `labels.<feed>.entries / .added_7d / .removed_7d` | label growth per live feed |

The report also shows the latest saved backtest. Layers that write observations must use one of the identifier keys above for a request that carried an identifier.
