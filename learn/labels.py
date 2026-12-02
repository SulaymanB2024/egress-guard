"""Read side of the label history: what each list contained on any date, what it added in a window, which domains were
removed or excepted, and the benign set. Everything is point-in-time: a query "as of D" never sees a change dated after D.

Two kinds of source, one interface. Live feeds (recorded nightly by store.record_snapshot) keep their adds and removes as
rows in list_changes. Backfilled hist:<feed> sources are snapshot files (store.record_history, learn/snapshots.py): their
membership on a date is the newest snapshot on or before it and their changes are the difference of consecutive snapshots.
Models and the backtest share this one definition of "listed on that day".

A domain is "listed in a source on date D" if it was in the source's baseline (its oldest snapshot) and not removed by D,
or was added by D and not removed since. Dates earlier than a source's baseline are unknown, never "not listed": a source
answers nothing about them (see Labels.known_at). Standard library only.
"""
from __future__ import annotations

import sqlite3
import statistics
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from learn import names, snapshots, store


@dataclass(frozen=True)
class Add:
    """A domain's first listing in a window. date is the first snapshot that contained it; the real add happened after
    `after`, the snapshot before (None when unknown), so the true date lies in (after, date]."""
    domain: str
    date: str
    source: str
    after: str | None
    batch: float    # share of the source's list that this snapshot added (a bulk import looks like a large batch)


@dataclass(frozen=True)
class HardNegative:
    domain: str
    date: str
    reason: str     # "removed" (a list took it out) or "excepted" (an allowlist rule names it)
    source: str


class _Flags(dict):
    """Baseline membership for a fixed set of domains (file-backed sources answer for the domains they were asked about)."""

    def __contains__(self, domain) -> bool:  # type: ignore[override]
        return bool(self.get(domain, False))


class ListingIndex:
    """listed(domain, as_of) for a fixed set of domains over some sources, without holding whole lists per date."""

    def __init__(self, baselines: dict, baseline_dates: dict[str, str], events: dict[str, dict[str, list[tuple[str, int, str]]]]):
        self._baselines, self._start, self._events = baselines, baseline_dates, events

    def listed_in(self, domain: str, as_of: str, early: bool = False) -> list[str]:
        """Sources listing the domain on as_of. A listing dated on a snapshot really began some time after the snapshot
        before it; early=True counts it from there (the benefit of the doubt, for baselines a model must beat)."""
        out = []
        for source, start in self._start.items():
            if as_of < start:
                continue
            state = domain in self._baselines[source]
            for date, change, lo in self._events[source].get(domain, ()):
                if (lo >= as_of) if early and change > 0 else (date > as_of):  # an early listing began after the snapshot before
                    break
                state = change > 0
            if state:
                out.append(source)
        return out

    def listed(self, domain: str, as_of: str, early: bool = False) -> bool:
        return bool(self.listed_in(domain, as_of, early))

    def first_listed_after(self, domain: str, after: str) -> str | None:
        """Earliest date > after on which the domain is added to any of the sources."""
        best = None
        for events in self._events.values():
            for date, change, _ in events.get(domain, ()):
                if change > 0 and date > after and (best is None or date < best):
                    best = date
        return best


class Labels:
    def __init__(self, db: sqlite3.Connection | None = None, snapshots_dir: Path | None = None, history_dir: Path | None = None):
        self.db = db or store.connect_readonly()
        self.snapshots = Path(snapshots_dir) if snapshots_dir else None
        self.history = Path(history_dir) if history_dir else None
        self._baseline: dict[str, set[str]] = {}
        self._membership: OrderedDict[tuple[str, str], frozenset[str]] = OrderedDict()
        self._previous: dict[tuple[str, str], str | None] = {}
        self._series: dict[str, snapshots.Series | None] = {}

    # -- sources and dates ------------------------------------------------------------------------------------------
    def series(self, source: str) -> snapshots.Series | None:
        """The snapshot files of a hist: source, or None for a live (row-based) source."""
        if source not in self._series:
            s = snapshots.Series(source, self.history) if source.startswith("hist:") else None
            self._series[source] = s if s is not None and s.exists() else None
        return self._series[source]

    def sources(self, *, prefix: str | None = None, kinds: tuple[str, ...] | None = None, exclude_kinds: tuple[str, ...] = ()) -> list[str]:
        rows = self.db.execute("SELECT source, kind FROM list_sources ORDER BY source").fetchall()
        return [s for s, k in rows if (prefix is None or s.startswith(prefix)) and (kinds is None or k in kinds) and k not in exclude_kinds]

    def baseline_date(self, source: str) -> str | None:
        row = self.db.execute("SELECT baseline_date FROM list_sources WHERE source=?", (source,)).fetchone()
        return row[0] if row else None

    def snapshot_dates(self, source: str) -> list[str]:
        return store.snapshot_dates(self.db, source)

    def previous_snapshot(self, source: str, date: str) -> str | None:
        key = (source, date)
        if key not in self._previous:
            self._previous[key] = self.db.execute("SELECT max(date) FROM list_snapshots WHERE source=? AND date<?", (source, date)).fetchone()[0]
        return self._previous[key]

    def known_at(self, source: str, as_of: str) -> bool:
        start = self.baseline_date(source)
        return bool(start) and as_of >= start

    def resolution_days(self, source: str, start: str | None = None, end: str | None = None) -> float | None:
        """Median gap in days between this source's snapshots inside [start, end]: how coarsely its adds are dated."""
        from datetime import date as _d
        dates = [d for d in self.snapshot_dates(source) if (not start or d >= start) and (not end or d <= end)]
        gaps = [(_d.fromisoformat(b) - _d.fromisoformat(a)).days for a, b in zip(dates, dates[1:])]
        return float(statistics.median(gaps)) if gaps else None

    # -- membership -------------------------------------------------------------------------------------------------
    def baseline(self, source: str) -> set[str] | frozenset[str]:
        series = self.series(source)
        if series:
            return series.names(series.dates()[0])
        if source not in self._baseline:
            self._baseline[source] = store.baseline(source, self.snapshots)
        return self._baseline[source]

    def membership(self, source: str, as_of: str) -> frozenset[str]:
        """Every domain the source listed on as_of."""
        if not self.known_at(source, as_of):
            raise ValueError(f"{source} has no history on {as_of} (baseline {self.baseline_date(source)})")
        series = self.series(source)
        if series:
            return series.membership(as_of)
        key = (source, as_of)
        if key in self._membership:
            self._membership.move_to_end(key)
            return self._membership[key]
        members = set(self.baseline(source))
        for domain, change in self.db.execute(
                "SELECT domain, change FROM list_changes WHERE source=? AND date<=? ORDER BY date, change DESC", (source, as_of)).fetchall():
            members.add(domain) if change == "add" else members.discard(domain)
        out = frozenset(members)
        self._membership[key] = out
        while len(self._membership) > 3:
            self._membership.popitem(last=False)
        return out

    def union_membership(self, sources: list[str], as_of: str) -> set[str]:
        out: set[str] = set()
        for source in sources:
            out |= self.membership(source, as_of)
        return out

    def index(self, domains, sources: list[str]) -> ListingIndex:
        """Listing lookups for these domains in these sources."""
        domains = set(domains)
        known = [s for s in sources if self.baseline_date(s)]
        baselines: dict = {}
        events: dict[str, dict[str, list[tuple[str, int, str]]]] = {s: {} for s in known}
        rows_sources = []
        for source in known:
            series = self.series(source)
            if series:
                flags, ev = series.events(domains)
                baselines[source], events[source] = _Flags(flags), ev
            else:
                baselines[source] = self.baseline(source)
                rows_sources.append(source)
        if rows_sources and domains:
            db = self.db
            db.execute("CREATE TEMP TABLE IF NOT EXISTS _q(domain TEXT PRIMARY KEY)")
            db.execute("DELETE FROM _q")
            db.executemany("INSERT OR IGNORE INTO _q(domain) VALUES(?)", ((d,) for d in domains))
            marks = ",".join("?" * len(rows_sources))
            for source, domain, date, change in db.execute(
                    f"SELECT c.source, c.domain, c.date, c.change FROM list_changes c JOIN _q q ON q.domain=c.domain "
                    f"WHERE c.source IN ({marks}) ORDER BY c.date, c.change DESC", rows_sources).fetchall():
                events[source].setdefault(domain, []).append((date, 1 if change == "add" else -1, self.previous_snapshot(source, date) or date))
            db.commit()  # end the transaction the temp-table writes opened: never keep a read snapshot pinned
        return ListingIndex(baselines, {s: self.baseline_date(s) for s in known}, events)

    # -- changes ----------------------------------------------------------------------------------------------------
    def _changes(self, source: str, kind: str, start: str, end: str):
        """(domain, date, before) for each add (kind='add') or removal (kind='remove') of the source dated in (start, end]."""
        series = self.series(source)
        if series:
            for before, date, added, removed in series.diffs(start, end):
                for d in (added if kind == "add" else removed):
                    yield d, date, before
            return
        for domain, date in self.db.execute(
                "SELECT domain, min(date) FROM list_changes WHERE source=? AND change=? AND date>? AND date<=? GROUP BY domain",
                (source, kind, start, end)).fetchall():
            yield domain, date, self.previous_snapshot(source, date)

    def adds(self, sources: list[str], start: str, end: str) -> dict[str, Add]:
        """Domains added to any of the sources in (start, end], each with its earliest add. Excludes nothing: callers
        drop domains that were already listed at `start` (Labels.index) and, if they want, bulk batches."""
        best: dict[str, tuple[str, str, str | None]] = {}
        batches: dict[tuple[str, str], float] = {}
        for source in sources:
            counts: dict[str, int] = {}
            for domain, date, before in self._changes(source, "add", start, end):
                counts[date] = counts.get(date, 0) + 1
                if domain not in best or date < best[domain][0]:
                    best[domain] = (date, source, before)
            for date, n in counts.items():
                prev = self.previous_snapshot(source, date)
                size = self.db.execute("SELECT entries FROM list_snapshots WHERE source=? AND date=?", (source, prev)).fetchone() if prev else None
                size = (size[0] if size and size[0] else None) or (self.db.execute("SELECT entries FROM list_sources WHERE source=?", (source,)).fetchone() or [0])[0] or 1
                batches[(source, date)] = n / size
        return {d: Add(d, date, source, before, batches.get((source, date), 0.0)) for d, (date, source, before) in best.items()}

    def excepted(self, as_of: str) -> dict[str, HardNegative]:
        """Hosts an allowlist rule (@@||host^) names on or before as_of: the strongest hard negatives."""
        out: dict[str, HardNegative] = {}
        for source in self.sources(kinds=("benign",)):
            start = self.baseline_date(source)
            if not start or start > as_of:
                continue
            for domain in self.baseline(source):
                out[domain] = HardNegative(domain, start, "excepted", source)
            for domain, date, _ in self._changes(source, "add", start, as_of):
                if domain not in out or date < out[domain].date:
                    out[domain] = HardNegative(domain, date, "excepted", source)
        return out

    def hard_negatives(self, as_of: str, *, removal_kinds: tuple[str, ...] = ("tracker", "ad", "mixed")) -> dict[str, HardNegative]:
        """Domains a list removed, or an allowlist excepts, on or before as_of, that no list carries on as_of.

        Removals are taken from the kinds in removal_kinds only: a name leaving a tracker or ad list is weak evidence it is
        benign, but a name leaving a malware or phishing feed has mostly expired or gone offline, which says nothing about
        whether it was ever safe. Pass removal_kinds=("tracker", "ad", "mixed", "malware", "phishing") to take them all.
        Exceptions outrank removals. `reason` says which a name is.
        """
        out: dict[str, HardNegative] = {}
        for source in self.sources(kinds=removal_kinds):
            start = self.baseline_date(source)
            if not start or start > as_of:
                continue
            for domain, date, _ in self._changes(source, "remove", "", as_of):
                if domain not in out or date < out[domain].date:
                    out[domain] = HardNegative(domain, date, "removed", source)
        if out:  # drop what any list still carries on as_of: same-kind lists by membership, the rest by lookup
            same = [s for s in self.sources(kinds=removal_kinds) if self.known_at(s, as_of)]
            listed = self.union_membership(same, as_of)
            out = {d: h for d, h in out.items() if d not in listed}
            rest = [s for s in self.sources(exclude_kinds=("benign",) + tuple(removal_kinds)) if self.known_at(s, as_of)]
            if out and rest:
                idx = self.index(out, rest)
                out = {d: h for d, h in out.items() if not idx.listed(d, as_of)}
        out.update(self.excepted(as_of))
        return out

    def retracted(self, sources: list[str], start: str, end: str, listed_at_start) -> dict[str, str]:
        """Domains the sources carried on `start` and removed in (start, end] without re-adding them by `end`: domain -> removal date."""
        gone: dict[str, str] = {}
        for source in sources:
            for domain, date, _ in self._changes(source, "remove", start, end):
                if domain in listed_at_start and (domain not in gone or date < gone[domain]):
                    gone[domain] = date
        if gone:
            idx = self.index(gone, sources)
            gone = {d: date for d, date in gone.items() if not idx.listed(d, end)}
        return gone

    def owner_first_seen(self, sources: list[str]) -> dict[str, str]:
        """owner (registrable domain) -> earliest date any of the sources carried a host of it (baseline members count as the baseline date)."""
        seen: dict[str, str] = {}

        def note(host: str, date: str) -> None:
            o = names.registrable(host)
            if o not in seen or date < seen[o]:
                seen[o] = date
        for source in sources:
            start = self.baseline_date(source) or ""
            for host in self.baseline(source):
                note(host, start)
            for host, date, _ in self._changes(source, "add", start, "9999-12-31"):
                note(host, date)
        return seen

    # -- benign -----------------------------------------------------------------------------------------------------
    def benign(self, set_name: str = "tranco-stable") -> dict[str, tuple[float | None, bool]]:
        """domain -> (mean rank, mixed). mixed means some host under the domain is listed (the owner also runs trackers)."""
        return {d: (r, bool(m)) for d, r, m in self.db.execute("SELECT domain, rank, mixed FROM benign WHERE set_name=?", (set_name,)).fetchall()}

    def name_sets(self, sources: list[str] | None = None) -> Iterable[Iterable[str]]:
        """Every distinct collection of names the (non-benign) sources have ever held, one at a time: each snapshot of a
        file-backed source, and for a live source its baseline and then all names it ever added. Streams, so a long
        history never sits in memory at once."""
        for source in sources or self.sources(exclude_kinds=("benign",)):
            series = self.series(source)
            if series:
                for date in series.dates():
                    yield series.names(date)
            else:
                yield self.baseline(source)
                yield {d for (d,) in self.db.execute("SELECT DISTINCT domain FROM list_changes WHERE source=? AND change='add'", (source,)).fetchall()}

    def screen(self, candidates: set[str]) -> tuple[set[str], set[str]]:
        """Of the candidate domains: (clean, mixed). clean = never listed, and no parent ever listed, by any source held;
        mixed = clean domains that have a listed host somewhere below them."""
        blocked: set[str] = set()
        mixed: set[str] = set()
        above = {c: names.parents(c)[1:] for c in candidates if len(names.parents(c)) > 1}
        for held in self.name_sets():
            for host in held:
                if host in candidates:
                    blocked.add(host)
                parts = host.split(".")
                for i in range(1, len(parts) - 1):
                    parent = ".".join(parts[i:])
                    if parent in candidates:
                        mixed.add(parent)
            for c, parents in above.items():
                if c not in blocked and any(p in held for p in parents):
                    blocked.add(c)
        return candidates - blocked, mixed - blocked


def owner(domain: str) -> str:
    """The grouping unit for evaluation: the registrable domain."""
    return names.registrable(domain)
