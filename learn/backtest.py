"""Backtest harness: how many days ahead of the public block lists is a model?

A scorer is a function f(domain, as_of) -> score (higher = more likely to be listed) that may only use information that
existed on `as_of` (point-in-time features; the harness cannot check this, so keep any feature table dated). If it has a
`fit(train)` method the harness calls it once per date D with the labels as of D. For each D:

  train    positives = every domain the target lists carried on D; benign = the benign set minus listed names, split by
           owner (registrable domain) so no owner is in both the train and test benign halves; hard negatives = names a
           list had removed or excepted by D.
  test     the domains the target lists first ADD in (D, D+horizon] that were not listed on D. Time split only; one row
           per domain, summarised both per domain and per owner (a family such as *.pandasuite.io counts once there).
  score    the scorer is called on a weekly grid of dates D, D+step, ... (before each domain's listing). A domain is
           flagged the first time its score exceeds a threshold tau. tau is set on the held-out benign half so that at
           most `fpr` of benign domains are ever flagged anywhere on the grid, the same rule the test domains face.
  report   recall at that FPR; lead days = listing date minus first flag date, median / p10 / p90 over flagged domains;
           the same for owners never listed before D ("novel owner"), which sibling rules cannot reach; and the flag rate
           on domains lists later retracted (hard negatives dated after D).

Add dates are only as precise as the gaps between a list's snapshots, so every lead is reported twice: `lead_days`
counts from the first snapshot that holds the domain (an upper bound on its add date) and `lead_days_conservative` from
the snapshot before it (a lower bound; a domain only counts as early if it was flagged before that). Report both.

Built-in baselines every model must beat, scored on the same domains and grid: `union_of_other_lists` (listed by any
non-target list on that date; a listing counts from the snapshot before the one that shows it, the benefit of the doubt), `same_owner_siblings` (number of listed hosts under the same registrable domain on D) and
`newly_registered_14d` (registered under 14 days before the date; needs a `registrations(domain, registered)` table or a
`registered` callable, and is reported as unavailable otherwise).

    python3 -B -m learn.backtest [--target hist:hagezi-pro.plus] [--horizon 90] [--fpr 0.01] [--dates 2025-06-01,...]

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Callable, Iterable

from learn import labels as labels_mod
from learn import names, store

Score = Callable[[str, str], float]


@dataclass
class Train:
    """What a model may learn from on date `as_of`. Nothing in it is dated later."""
    as_of: str
    positives: frozenset[str]                       # listed by the target lists on as_of
    benign: list[str]                               # benign domains (train half), none listed on as_of
    labels: labels_mod.Labels = field(repr=False)
    _hard: dict | None = field(default=None, repr=False)

    @property
    def hard_negatives(self) -> dict[str, labels_mod.HardNegative]:
        """Removed from a tracker/ad list or excepted by an allowlist by as_of, and not listed on as_of (computed on first use)."""
        if self._hard is None:
            self._hard = self.labels.hard_negatives(self.as_of)
        return self._hard


# --- small helpers -----------------------------------------------------------------------------------------------

def _bucket(key: str, salt: str = "") -> int:
    return zlib.crc32(f"{salt}:{key}".encode()) % 10_000


def _sample(items: Iterable[str], n: int | None, salt: str) -> list[str]:
    items = sorted(set(items))
    if n is None or len(items) <= n:
        return items
    return sorted(items, key=lambda d: _bucket(d, salt))[:n]


def percentile(sorted_values: list[float], q: float) -> float | None:
    if not sorted_values:
        return None
    pos = (len(sorted_values) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


def lead_summary(leads: list[int]) -> dict:
    values = sorted(leads)
    r = lambda x: None if x is None else round(x, 1)  # noqa: E731
    return {"n": len(values), "median": r(percentile(values, 0.5)), "p10": r(percentile(values, 0.1)),
            "p90": r(percentile(values, 0.9)), "mean": r(sum(values) / len(values)) if values else None}


def _days(a: str, b: str) -> int:
    return (date.fromisoformat(a) - date.fromisoformat(b)).days


def grid(start: str, end: str, step: int) -> list[str]:
    out, d = [], date.fromisoformat(start)
    stop = date.fromisoformat(end)
    while d <= stop:
        out.append(d.isoformat())
        d += timedelta(days=step)
    return out


def threshold(benign_max: list[float], fpr: float) -> float:
    """Score above which at most `fpr` of the benign domains lie (ties never flagged): flag when score > threshold."""
    ordered = sorted(benign_max, reverse=True)
    allowed = int(fpr * len(ordered))
    return ordered[allowed] if allowed < len(ordered) else -math.inf


# --- baselines ---------------------------------------------------------------------------------------------------

class Baselines:
    """The comparison scorers for one date D, built from the same label store as the model's training data."""

    def __init__(self, lab: labels_mod.Labels, target: list[str], others: list[str], as_of: str, positives: frozenset[str],
                 domains: list[str], registered: Callable[[str], str | None] | None):
        self.as_of = as_of
        self.other_index = lab.index(domains, others) if others else None
        self.siblings = Counter(names.registrable(h) for h in positives)
        self.registered = registered

    def union_of_other_lists(self, domain: str, as_of: str) -> float:
        return 1.0 if self.other_index and self.other_index.listed(domain, as_of, early=True) else 0.0

    def same_owner_siblings(self, domain: str, as_of: str) -> float:
        return float(self.siblings.get(names.registrable(domain), 0))

    def newly_registered_14d(self, domain: str, as_of: str) -> float:
        when = self.registered(names.registrable(domain)) if self.registered else None
        return 1.0 if when and 0 <= _days(as_of, when) < 14 else 0.0


def registrations_lookup(db) -> Callable[[str], str | None] | None:
    """registered(owner) from an optional `registrations(domain, registered)` table (ISO dates), else None."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='registrations'").fetchone():
        return None
    if not db.execute("SELECT 1 FROM registrations LIMIT 1").fetchone():
        return None
    cache: dict[str, str | None] = {}

    def lookup(owner: str) -> str | None:
        if owner not in cache:
            row = db.execute("SELECT registered FROM registrations WHERE domain=?", (owner,)).fetchone()
            cache[owner] = row[0] if row else None
        return cache[owner]
    return lookup


# --- the run -----------------------------------------------------------------------------------------------------

def _wrap(obj, name: str | None) -> tuple[str, Score, Callable | None]:
    score = getattr(obj, "score", None) or obj
    return name or getattr(obj, "name", None) or getattr(obj, "__name__", None) or type(obj).__name__, score, getattr(obj, "fit", None)


def _owner_first_seen(lab: labels_mod.Labels, target: list[str]) -> dict[str, str]:
    """owner -> earliest date any target list carried a host of that owner (baseline members count as their baseline date)."""
    seen: dict[str, str] = {}
    for source in target:
        start = lab.baseline_date(source) or ""
        for host in lab.baseline(source):
            o = names.registrable(host)
            if o not in seen or start < seen[o]:
                seen[o] = start
        for host, day in lab.db.execute("SELECT domain, min(date) FROM list_changes WHERE source=? AND change='add' GROUP BY domain", (source,)):
            o = names.registrable(host)
            if o not in seen or day < seen[o]:
                seen[o] = day
    return seen


def run(scorers: dict[str, object] | None = None, dates: list[str] | None = None, *, target: list[str], others: list[str] | None = None,
        horizon: int = 90, fpr: float = 0.01, step: int = 7, benign_set: str = "tranco-stable", max_test: int | None = 40_000,
        max_benign: int | None = 20_000, batch_max: float = 0.25, train_share: float = 0.6, seed: str = "bt1",
        registered: Callable[[str], str | None] | None = None, visible: Callable[[str], str | None] | None = None, db=None,
        log: Callable[[str], None] = lambda s: None) -> dict:
    """Backtest every scorer (plus the baselines) on each date. Returns a JSON-serialisable result.

    batch_max: adds on a snapshot that grew the list by more than this share are bulk imports, not discoveries, and are
    left out of the test set (counted in `excluded.bulk`). fpr: share of benign test domains that may ever be flagged.
    visible(domain) -> ISO date: the first day a model could have scored the domain (its registration or first sighting);
    flags before it are not allowed. Defaults to the registration date from the `registrations` table when there is one; with
    neither, every domain is assumed visible from D and lead times of features that do not depend on first sight (name
    shape) are upper bounds (result["visibility"] says which).
    """
    db = db or store.connect()
    lab = labels_mod.Labels(db)
    target = list(target)
    for s in target:
        if not lab.baseline_date(s):
            raise ValueError(f"unknown target source {s!r}; known: {', '.join(lab.sources())}")
    if others is None:
        family = "hist:" if target[0].startswith("hist:") else ""
        others = [s for s in lab.sources(exclude_kinds=("benign",)) if s not in target and s.startswith(family) and (family or not s.startswith("hist:"))]
    latest = min(lab.snapshot_dates(s)[-1] for s in target)
    first = max(lab.baseline_date(s) for s in target)
    dates = dates or auto_dates(first, latest, horizon)
    benign_all = lab.benign(benign_set)
    if not benign_all:
        raise RuntimeError(f"benign set {benign_set!r} is empty: run python3 -B -m learn.benign build")
    registered = registered if registered is not None else registrations_lookup(db)
    if visible is None and registered is not None:
        visible = lambda d: registered(names.registrable(d))  # noqa: E731
    owners_seen = _owner_first_seen(lab, target)
    wrapped = [_wrap(obj, name) for name, obj in (scorers or {}).items()]
    out_dates, pooled = [], {}
    for D in dates:
        t0 = time.monotonic()
        if D < first:
            raise ValueError(f"{D} is before the target history begins ({first})")
        end = min((date.fromisoformat(D) + timedelta(days=horizon)).isoformat(), latest)
        if end <= D:
            log(f"{D}: no observed window after this date, skipped")
            continue
        positives = lab.union_membership(target, D)
        adds = lab.adds(target, D, end)
        idx = lab.index(list(adds), target)
        excluded = Counter()
        test = {}
        for domain, add in adds.items():
            if idx.listed(domain, D):
                excluded["listed_at_D"] += 1
            elif add.batch > batch_max:
                excluded["bulk"] += 1
            else:
                test[domain] = add
        relisted = sum(a.relisted for a in test.values())
        names_test = _sample(test, max_test, seed + D)
        test = {d: test[d] for d in names_test}
        benign_names = [d for d in benign_all if d not in positives]
        owner_of = {d: names.registrable(d) for d in benign_names}
        benign_train = [d for d in benign_names if _bucket(owner_of[d], seed) < train_share * 10_000]
        benign_test = _sample((d for d in benign_names if _bucket(owner_of[d], seed) >= train_share * 10_000), max_benign, seed + D)
        if not benign_test:
            raise ValueError(f"{D}: no benign test domains (benign set {benign_set!r} has {len(benign_names)} usable names in "
                             f"{len({owner_of[d] for d in benign_names})} owners); rebuild it with python3 -B -m learn.benign build")
        excepted = {d: h for d, h in lab.excepted(end).items() if d not in positives}
        target_kinds = {r[0] for r in db.execute("SELECT kind FROM list_sources WHERE source IN (%s)" % ",".join("?" * len(target)), target)}
        retracted = lab.retracted(target, D, end, positives) if target_kinds <= {"tracker", "ad", "mixed"} else {}
        excepted_names = _sample(excepted, 5_000, seed + D)
        retracted_names = _sample(retracted, 5_000, seed + D)
        train = Train(D, positives, benign_train, lab)
        owner_test = {d: names.registrable(d) for d in test}
        novel = {d for d in test if owners_seen.get(owner_test[d], "9999") > D}
        base = Baselines(lab, target, others, D, positives, [*test, *benign_test, *excepted_names, *retracted_names], registered)
        contenders = [(n, s, f) for n, s, f in wrapped]
        contenders += [("union_of_other_lists", base.union_of_other_lists, None), ("same_owner_siblings", base.same_owner_siblings, None)]
        if registered:
            contenders.append(("newly_registered_14d", base.newly_registered_14d, None))
        result = {"date": D, "window_end": end, "horizon_days": horizon, "targets": target, "positives_at_D": len(positives),
                  "added_in_window": len(adds), "excluded": dict(excluded), "relisted_in_test": relisted, "test": len(test),
                  "test_owners": len(set(owner_test.values())), "novel_owner_test": len(novel), "benign_test": len(benign_test),
                  "benign_train": len(benign_train), "hard_negatives": {"excepted": len(excepted), "retracted": len(retracted)},
                  "resolution_days": {s: lab.resolution_days(s, D, end) for s in target}, "scorers": {}}
        bgrid = grid(D, end, step)
        start_of = (lambda d: max(D, (visible(d) or D))) if visible else (lambda d: D)  # noqa: E731
        for name, score, fit in contenders:
            if fit:
                fit(train)
            bmax = [max((score(d, g) for g in bgrid if g >= start_of(d)), default=-math.inf) for d in benign_test]
            tau = threshold(bmax, fpr)
            realized = sum(m > tau for m in bmax) / len(bmax)
            lead, lead_c, flagged_dates = [], [], {}
            for domain, add in test.items():
                low = max(add.after or D, D)
                first_flag = None
                for g in bgrid:
                    if g >= add.date:
                        break
                    if g >= start_of(domain) and score(domain, g) > tau:
                        first_flag = g
                        break
                flagged_dates[domain] = first_flag
                if first_flag:
                    lead.append(_days(add.date, first_flag))
                    if first_flag < low:
                        lead_c.append(_days(low, first_flag))
            flag_rate = lambda group: (round(sum(max((score(d, g) for g in bgrid if g >= start_of(d)), default=-math.inf) > tau for d in group) / len(group), 4)  # noqa: E731
                                       if group else None)
            flagged = [d for d, g in flagged_dates.items() if g]
            by_owner: dict[str, bool] = {}
            for d in test:
                by_owner[owner_test[d]] = by_owner.get(owner_test[d], False) or bool(flagged_dates[d])
            nov_flag = [d for d in novel if flagged_dates[d]]
            nov_lead = [_days(test[d].date, flagged_dates[d]) for d in nov_flag]
            result["scorers"][name] = {
                "threshold": None if tau == -math.inf else round(tau, 6), "fpr": None if realized is None else round(realized, 5),
                "recall": round(len(flagged) / len(test), 4) if test else None, "flagged": len(flagged),
                "recall_conservative": round(len(lead_c) / len(test), 4) if test else None,
                "owner_recall": round(sum(by_owner.values()) / len(by_owner), 4) if by_owner else None,
                "lead_days": lead_summary(lead), "lead_days_conservative": lead_summary(lead_c),
                "novel_owner": {"n": len(novel), "recall": round(len(nov_flag) / len(novel), 4) if novel else None, "lead_days": lead_summary(nov_lead)},
                "hard_negative_flag_rate": {"excepted": flag_rate(excepted_names), "retracted": flag_rate(retracted_names)}}
            p = pooled.setdefault(name, {"test": 0, "flagged": 0, "lead": [], "lead_c": [], "novel": 0, "novel_flagged": 0, "nov_lead": [],
                                         "owners": 0, "owners_flagged": 0, "benign": 0, "benign_flagged": 0})
            p["test"] += len(test)
            p["flagged"] += len(flagged)
            p["lead"] += lead
            p["lead_c"] += lead_c
            p["novel"] += len(novel)
            p["novel_flagged"] += len(nov_flag)
            p["nov_lead"] += nov_lead
            p["owners"] += len(by_owner)
            p["owners_flagged"] += sum(by_owner.values())
            p["benign"] += len(bmax)
            p["benign_flagged"] += sum(m > tau for m in bmax)
        out_dates.append(result)
        log(f"{D}: {len(test):,} new, {len(positives):,} listed, {len(benign_test):,} benign, {time.monotonic() - t0:.0f}s")
    summary = {}
    for name, p in pooled.items():
        summary[name] = {"test": p["test"], "recall": round(p["flagged"] / p["test"], 4) if p["test"] else None,
                         "recall_conservative": round(len(p["lead_c"]) / p["test"], 4) if p["test"] else None,
                         "fpr": round(p["benign_flagged"] / p["benign"], 5) if p["benign"] else None,
                         "owner_recall": round(p["owners_flagged"] / p["owners"], 4) if p["owners"] else None,
                         "lead_days": lead_summary(p["lead"]), "lead_days_conservative": lead_summary(p["lead_c"]),
                         "novel_owner": {"n": p["novel"], "recall": round(p["novel_flagged"] / p["novel"], 4) if p["novel"] else None,
                                         "lead_days": lead_summary(p["nov_lead"])}}
    unavailable = [] if registered else ["newly_registered_14d (no registrations table or NRD data yet)"]
    return {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "targets": target, "others": others, "horizon_days": horizon,
            "visibility": "registration dates" if visible else "assumed visible from D (lead times of name-shape features are upper bounds)",
            "fpr_target": fpr, "step_days": step, "benign_set": benign_set, "dates": out_dates, "pooled": summary, "unavailable": unavailable}


def auto_dates(first: str, latest: str, horizon: int, every: int = 30, snapshots: list[str] | None = None) -> list[str]:
    """First snapshot date, then roughly every `every` days while a full horizon is still observed. With the snapshot dates
    of the target lists, each date moves to the next real snapshot, so two dates never see the same window."""
    out, d = [], date.fromisoformat(first)
    while (d + timedelta(days=horizon)).isoformat() <= latest:
        pick = d.isoformat()
        if snapshots:
            pick = next((s for s in snapshots if s >= pick), None)
            if pick is None or (pick in out) or (date.fromisoformat(pick) + timedelta(days=horizon)).isoformat() > latest:
                d += timedelta(days=every)
                continue
        out.append(pick)
        d += timedelta(days=every)
    return out or [first]


def format_report(result: dict) -> str:
    lines = [f"backtest of {', '.join(result['targets'])}: horizon {result['horizon_days']} d, FPR {result['fpr_target']:.1%} on benign set "
             f"{result['benign_set']}, grid every {result['step_days']} d, {len(result['dates'])} dates"]
    lines.append(f"visibility: {result['visibility']}")
    lines.append(f"{'scorer':26s} {'new':>7s} {'recall':>7s} {'owners':>7s} {'FPR':>6s} {'lead med':>9s} {'p10':>5s} {'cons rec':>8s} {'cons med':>8s} {'novel rec':>9s} {'novel lead':>10s}")
    for name, p in result["pooled"].items():
        f = lambda x, fmt: "-" if x is None else format(x, fmt)  # noqa: E731
        lines.append(f"{name:26s} {p['test']:>7,} {f(p['recall'], '.1%'):>7s} {f(p['owner_recall'], '.1%'):>7s} {f(p['fpr'], '.2%'):>6s} "
                     f"{f(p['lead_days']['median'], '.0f'):>9s} {f(p['lead_days']['p10'], '.0f'):>5s} {f(p['recall_conservative'], '.1%'):>8s} {f(p['lead_days_conservative']['median'], '.0f'):>8s} "
                     f"{f(p['novel_owner']['recall'], '.1%'):>9s} {f(p['novel_owner']['lead_days']['median'], '.0f'):>10s}")
    for item in result["unavailable"]:
        lines.append(f"unavailable: {item}")
    return "\n".join(lines)


def save(result: dict, directory=None) -> "Path":
    from pathlib import Path
    out = Path(directory) if directory else store.learn_dir() / "backtests"
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = out / f"{time.strftime('%Y%m%dT%H%M%S')}-{result['targets'][0].replace(':', '_')}.json"
    path.write_text(json.dumps(result, indent=1))
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", default="hist:hagezi-pro.plus", help="comma list of the list sources a model must beat")
    parser.add_argument("--others", help="comma list for the union baseline (default: the other lists of the same family)")
    parser.add_argument("--dates", help="comma list of dates D (default: monthly from the first snapshot)")
    parser.add_argument("--every", type=int, default=30, help="days between automatic dates D")
    parser.add_argument("--horizon", type=int, default=90)
    parser.add_argument("--fpr", type=float, default=0.01)
    parser.add_argument("--step", type=int, default=7)
    parser.add_argument("--max-test", type=int, default=40_000)
    parser.add_argument("--max-benign", type=int, default=20_000)
    parser.add_argument("--lexical", action="store_true", help="also score the reference character n-gram model (learn/backtest_lexical.py)")
    parser.add_argument("--save", action="store_true", help="write the full result to <learn dir>/backtests/")
    args = parser.parse_args(argv)
    scorers = {}
    if args.lexical:
        from learn.backtest_lexical import LexicalNB
        scorers["lexical_nb"] = LexicalNB()
    dates = args.dates.split(",") if args.dates else None
    if dates is None:
        lab = labels_mod.Labels()
        targets = args.target.split(",")
        snaps = sorted({d for t in targets for d in lab.snapshot_dates(t)})
        dates = auto_dates(max(lab.baseline_date(t) for t in targets), min(lab.snapshot_dates(t)[-1] for t in targets), args.horizon, args.every, snaps)
    result = run(scorers, dates, target=args.target.split(","),
                 others=args.others.split(",") if args.others else None, horizon=args.horizon, fpr=args.fpr, step=args.step,
                 max_test=args.max_test, max_benign=args.max_benign, log=lambda s: print(s, file=sys.stderr, flush=True))
    print(format_report(result))
    if args.save:
        print(save(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
