"""Read side of the label history: what each list contained on any date, what it added in a window, which domains were
removed or excepted, and the benign set. Everything is point-in-time: a query "as of D" never sees a change dated after D.

The write side is store.record_snapshot (live, nightly) and learn/history.py (backfill); this module only reads
list_changes, list_snapshots, the baseline files and the benign table, so models and the backtest share one definition of
"listed on that day". Standard library only.

A domain is "listed in a source on date D" if it was in the source's baseline (its oldest snapshot) and not removed by D,
or was added by D and not removed since. Dates earlier than a source's baseline are unknown, never "not listed": a source
answers nothing about them (see Labels.known_at).
"""
from __future__ import annotations

import sqlite3
import statistics
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

from learn import names, store


@dataclass(frozen=True)
class Add:
    """A domain's first listing in a window. date is the first snapshot that contained it; the real add happened after
    `after`, the snapshot before (None when unknown), so the true date lies in (after, date]."""
    domain: str
    date: str
    source: str
    after: str | None
    relisted: bool  # it was listed in some source before the window and had been removed (a re-add, not a new name)
    batch: float    # share of the source's list that this snapshot added (a bulk import looks like a large batch)


@dataclass(frozen=True)
class HardNegative:
    domain: str
    date: str
    reason: str     # "removed" (a list took it out) or "excepted" (an allowlist rule names it)
    source: str


class ListingIndex:
    """listed(domain, as_of) for a fixed set of domains over some sources, without holding whole lists per date."""

    def __init__(self, baselines: dict[str, set[str]], baseline_dates: dict[str, str], events: dict[str, dict[str, list[tuple[str, int, str]]]]):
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
    def __init__(self, db: sqlite3.Connection | None = None, snapshots: Path | None = None):
        self.db = db or store.connect()
        self.snapshots = Path(snapshots) if snapshots else None
        self._baseline: dict[str, set[str]] = {}
        self._membership: OrderedDict[tuple[str, str], frozenset[str]] = OrderedDict()
        self._previous: dict[tuple[str, str], str | None] = {}

    # -- sources and dates --------------------------------------------------------------------------------------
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

    # -- membership -----------------------------------------------------------------------------------------------
    def baseline(self, source: str) -> set[str]:
        if source not in self._baseline:
            self._baseline[source] = store.baseline(source, self.snapshots)
        return self._baseline[source]

    def membership(self, source: str, as_of: str) -> frozenset[str]:
        """Every domain the source listed on as_of (replays the changes up to that date over the baseline)."""
        key = (source, as_of)
        if key in self._membership:
            self._membership.move_to_end(key)
            return self._membership[key]
        if not self.known_at(source, as_of):
            raise ValueError(f"{source} has no history on {as_of} (baseline {self.baseline_date(source)})")
        members = set(self.baseline(source))
        for domain, change in self.db.execute(
                "SELECT domain, change FROM list_changes WHERE source=? AND date<=? ORDER BY date, change DESC", (source, as_of)):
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
        """Listing lookups for these domains in these sources (events loaded by join, baselines from their files)."""
        db = self.db
        db.execute("CREATE TEMP TABLE IF NOT EXISTS _q(domain TEXT PRIMARY KEY)")
        db.execute("DELETE FROM _q")
        db.executemany("INSERT OR IGNORE INTO _q(domain) VALUES(?)", ((d,) for d in domains))
        marks = ",".join("?" * len(sources))
        events: dict[str, dict[str, list[tuple[str, int, str]]]] = {s: {} for s in sources}
        for source, domain, date, change in db.execute(
                f"SELECT c.source, c.domain, c.date, c.change FROM list_changes c JOIN _q q ON q.domain=c.domain "
                f"WHERE c.source IN ({marks}) ORDER BY c.date, c.change DESC", sources):
            events[source].setdefault(domain, []).append((date, 1 if change == "add" else -1, self.previous_snapshot(source, date) or date))
        known = [s for s in sources if self.baseline_date(s)]
        return ListingIndex({s: self.baseline(s) for s in known}, {s: self.baseline_date(s) for s in known},
                            {s: events[s] for s in known})

    # -- changes ----------------------------------------------------------------------------------------------------
    def adds(self, sources: list[str], start: str, end: str) -> dict[str, Add]:
        """Domains added to any of the sources in (start, end], each with its earliest add. Excludes nothing: callers
        drop domains that were already listed at `start` (Labels.index) and, if they want, bulk batches."""
        marks = ",".join("?" * len(sources))
        rows = self.db.execute(
            f"SELECT domain, source, min(date) FROM list_changes WHERE source IN ({marks}) AND change='add' AND date>? AND date<=? "
            f"GROUP BY domain, source", [*sources, start, end]).fetchall()
        best: dict[str, tuple[str, str]] = {}
        for domain, source, date in rows:
            if domain not in best or date < best[domain][0]:
                best[domain] = (date, source)
        batches: dict[tuple[str, str], float] = {}
        for source in sources:
            for date, added in self.db.execute(
                    "SELECT date, count(*) FROM list_changes WHERE source=? AND change='add' AND date>? AND date<=? GROUP BY date",
                    (source, start, end)):
                prev = self.previous_snapshot(source, date)
                size = None
                if prev:
                    size = self.db.execute("SELECT entries FROM list_snapshots WHERE source=? AND date=?", (source, prev)).fetchone()
                size = (size[0] if size and size[0] else None) or (self.db.execute("SELECT entries FROM list_sources WHERE source=?", (source,)).fetchone() or [0])[0] or 1
                batches[(source, date)] = added / size
        removed_before = set()
        if best:
            for (domain,) in self.db.execute(
                    f"SELECT DISTINCT domain FROM list_changes WHERE source IN ({marks}) AND change='remove' AND date<=?", [*sources, start]):
                removed_before.add(domain)
        out = {}
        for domain, (date, source) in best.items():
            out[domain] = Add(domain, date, source, self.previous_snapshot(source, date), domain in removed_before, batches.get((source, date), 0.0))
        return out

    def excepted(self, as_of: str) -> dict[str, HardNegative]:
        """Hosts an allowlist rule (@@||host^) names on or before as_of: the strongest hard negatives."""
        out: dict[str, HardNegative] = {}
        for source in self.sources(kinds=("benign",)):
            start = self.baseline_date(source)
            if not start or start > as_of:
                continue
            for domain in self.baseline(source):
                out[domain] = HardNegative(domain, start, "excepted", source)
            for domain, date in self.db.execute(
                    "SELECT domain, min(date) FROM list_changes WHERE source=? AND change='add' AND date<=? GROUP BY domain", (source, as_of)):
                out.setdefault(domain, HardNegative(domain, date, "excepted", source))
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
            if not self.known_at(source, as_of):
                continue
            for domain, date in self.db.execute(
                    "SELECT domain, min(date) FROM list_changes WHERE source=? AND change='remove' AND date<=? GROUP BY domain", (source, as_of)):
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
        marks = ",".join("?" * len(sources))
        gone = {d: date for d, date in self.db.execute(
            f"SELECT domain, min(date) FROM list_changes WHERE source IN ({marks}) AND change='remove' AND date>? AND date<=? GROUP BY domain",
            [*sources, start, end]) if d in listed_at_start}
        if gone:
            idx = self.index(gone, sources)
            gone = {d: date for d, date in gone.items() if not idx.listed(d, end)}
        return gone

    # -- benign ---------------------------------------------------------------------------------------------------
    def benign(self, set_name: str = "tranco-stable") -> dict[str, tuple[float | None, bool]]:
        """domain -> (mean rank, mixed). mixed means some host under the domain is listed (the owner also runs trackers)."""
        return {d: (r, bool(m)) for d, r, m in self.db.execute("SELECT domain, rank, mixed FROM benign WHERE set_name=?", (set_name,))}

    def ever_listed(self, sources: list[str] | None = None) -> set[str]:
        """Every host any (non-benign) source has listed at any snapshot we hold."""
        out: set[str] = set()
        for source in sources or self.sources(exclude_kinds=("benign",)):
            out |= self.baseline(source)
            out.update(d for (d,) in self.db.execute("SELECT DISTINCT domain FROM list_changes WHERE source=? AND change='add'", (source,)))
        return out


def owner(domain: str) -> str:
    """The grouping unit for evaluation: the registrable domain."""
    return names.registrable(domain)
