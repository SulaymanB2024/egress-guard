"""History as files: one gzip snapshot per feed per date, read back through learn/labels.py.

Backfilled history (hist:* sources) is far too churny to keep as database rows: a threat feed that swaps a million names
between two captures would add millions of rows to the store every month. A snapshot file costs a few MB, so each feed is
kept as `snapshots/hist/<feed>/<YYYY-MM-DD>.txt.gz` (sorted names, one per line), the oldest being the baseline, and
everything the label reader needs is derived from the files:

  membership at a date    the newest snapshot on or before it
  adds / removes          the difference of consecutive snapshots, dated to the later one (the earlier one bounds the date)
  listing events          for chosen domains only, found by walking the snapshots (names are held as sorted 64-bit hashes
                          in memory, 8 bytes each, so a whole feed history fits in a few hundred MB)

Standard library only. Hashes are Python's per-process string hash: they are never written to disk.
"""
from __future__ import annotations

import gzip
import os
import re
from array import array
from bisect import bisect_left
from collections import OrderedDict
from pathlib import Path
from typing import Iterable

_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}\.txt\.gz$")
_HASH_BUDGET = 48_000_000  # hashed entries kept in memory across all series (8 bytes each)


def root_dir() -> Path:
    from learn import store
    return store.learn_dir() / "snapshots" / "hist"


def _stem(source: str) -> str:
    return source.split(":", 1)[-1].replace("/", "_")


class _Cache:
    """Small LRU for decoded snapshots, shared by every Series in the process."""

    def __init__(self) -> None:
        self.names: OrderedDict[Path, frozenset] = OrderedDict()
        self.hashes: OrderedDict[Path, array] = OrderedDict()
        self.hashed = 0

    def clear(self) -> None:
        self.names.clear()
        self.hashes.clear()
        self.hashed = 0


CACHE = _Cache()


class Series:
    def __init__(self, source: str, root: Path | None = None):
        self.source = source
        self.dir = Path(root) if root else root_dir()
        self.dir = self.dir / _stem(source)

    # -- files ------------------------------------------------------------------------------------------------------
    def dates(self) -> list[str]:
        return sorted(p.name[:10] for p in self.dir.iterdir() if _DATE.match(p.name)) if self.dir.is_dir() else []

    def exists(self) -> bool:
        return bool(self.dates())

    def path(self, date: str) -> Path:
        return self.dir / f"{date}.txt.gz"

    def write(self, date: str, domains: Iterable[str]) -> int:
        """Store the full list as of `date`, atomically. Dates only move forward: history is recorded in order."""
        last = self.dates()[-1:] or [""]
        if date < last[0]:
            raise ValueError(f"{self.source}: snapshot dated {date} is older than the last one ({last[0]}); history is recorded in order")
        names = sorted(set(domains))
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.dir / f".{date}.tmp"
        tmp.write_bytes(gzip.compress("\n".join(names).encode(), compresslevel=6, mtime=0))
        os.replace(tmp, self.path(date))
        CACHE.names.pop(self.path(date), None)
        CACHE.hashes.pop(self.path(date), None)
        return len(names)

    def at(self, as_of: str) -> str | None:
        """Date of the newest snapshot on or before as_of."""
        best = None
        for d in self.dates():
            if d <= as_of:
                best = d
            else:
                break
        return best

    def previous(self, date: str) -> str | None:
        before = [d for d in self.dates() if d < date]
        return before[-1] if before else None

    # -- reading ----------------------------------------------------------------------------------------------------
    def names(self, date: str) -> frozenset[str]:
        path = self.path(date)
        if path in CACHE.names:
            CACHE.names.move_to_end(path)
            return CACHE.names[path]
        text = gzip.decompress(path.read_bytes()).decode("utf-8", errors="replace")
        out = frozenset(text.split("\n")) - {""}
        CACHE.names[path] = out
        while len(CACHE.names) > 3:
            CACHE.names.popitem(last=False)
        return out

    def hashes(self, date: str) -> array:
        """Sorted 64-bit hashes of a snapshot's names, for membership tests that need 8 bytes per name."""
        path = self.path(date)
        if path in CACHE.hashes:
            CACHE.hashes.move_to_end(path)
            return CACHE.hashes[path]
        out = array("q", sorted(map(hash, self.names(date))))
        CACHE.hashes[path] = out
        CACHE.hashed += len(out)
        while CACHE.hashed > _HASH_BUDGET and len(CACHE.hashes) > 1:
            _, dropped = CACHE.hashes.popitem(last=False)
            CACHE.hashed -= len(dropped)
        return out

    def membership(self, as_of: str) -> frozenset[str]:
        date = self.at(as_of)
        if date is None:
            raise ValueError(f"{self.source} has no history on {as_of} (baseline {(self.dates() or ['none'])[0]})")
        return self.names(date)

    def diffs(self, start: str, end: str):
        """(before, date, added, removed) for each snapshot dated in (start, end], against the snapshot before it.
        `before` bounds when the changes really happened: after it and no later than `date`."""
        dates = self.dates()
        for i, date in enumerate(dates):
            if i == 0 or date <= start or date > end:
                continue
            prev, cur = self.names(dates[i - 1]), self.names(date)
            yield dates[i - 1], date, cur - prev, prev - cur

    def events(self, domains: Iterable[str]) -> tuple[dict[str, bool], dict[str, list[tuple[str, int, str]]]]:
        """For the given domains: whether each was in the baseline, and its listing events after it as (date, +1/-1, before)
        where `before` is the snapshot that did not yet show the change."""
        dates = self.dates()
        wanted = {d: hash(d) for d in domains}
        if not dates:
            return {}, {}

        def present(arr: array, h: int) -> bool:
            i = bisect_left(arr, h)
            return i < len(arr) and arr[i] == h

        first = self.hashes(dates[0])
        state = {d: present(first, h) for d, h in wanted.items()}
        baseline = dict(state)
        events: dict[str, list[tuple[str, int, str]]] = {}
        for prev_date, date in zip(dates, dates[1:]):
            arr = self.hashes(date)
            for d, h in wanted.items():
                now = present(arr, h)
                if now != state[d]:
                    events.setdefault(d, []).append((date, 1 if now else -1, prev_date))
                    state[d] = now
        return baseline, events

    def size(self) -> int:
        return sum(p.stat().st_size for p in self.dir.iterdir()) if self.dir.is_dir() else 0
