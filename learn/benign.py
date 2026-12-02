"""The benign set: stable top-ranked domains that no list has ever carried.

    python3 -B -m learn.benign build [--months 12] [--top 100000] [--min-present 12]

A domain is in the set when it was in the Tranco top N (tranco-list.eu, a research ranking built from Cisco Umbrella,
Majestic, Chrome UX Report, Cloudflare Radar and Farsight) in at least `min-present` of the monthly lists, and no source
in the store has ever listed it or any parent of it (so it was never blocked by a list we hold). Domains that are not
themselves listed but have listed hosts underneath (google.com with an ads subdomain on a list) stay in, marked mixed:
their owner also runs trackers, which is exactly the hard case. The Tranco list IDs, dates and counts are stored in the
`datasets` table so every number can be traced to a stable list.

Caveat (docs/learning-research-2026-12.md): popular domains are an easy negative class, so a false-positive rate measured
here is a floor. The backtest also reports the rate on the hard negatives (domains lists removed or excepted).
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import date, datetime, timezone

from learn import history, labels, store

SET_NAME = "tranco-stable"
API = "https://tranco-list.eu/api/lists/date/{}"
DOWNLOAD = "https://tranco-list.eu/download/{}/{}"


def month_starts(end: date, months: int) -> list[date]:
    out, y, m = [], end.year, end.month
    for _ in range(months):
        out.append(date(y, m, 1))
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return sorted(out)


def fetch_lists(dates: list[date], top: int, get=history.http_get) -> tuple[list[dict], list[dict[str, int]]]:
    """(provenance, rank maps) for the Tranco list built on each date. get(url) -> bytes is injectable for tests."""
    meta, ranks = [], []
    for day in dates:
        info = json.loads(get(API.format(day.isoformat())))
        if not info.get("available"):
            continue
        if not re.fullmatch(r"[A-Za-z0-9]{3,12}", str(info.get("list_id", ""))):
            raise ValueError(f"unexpected Tranco list id {info.get('list_id')!r}")
        body = get(DOWNLOAD.format(info["list_id"], top)).decode("utf-8", errors="replace")
        ranking = {}
        for line in body.splitlines():
            rank, _, domain = line.partition(",")
            if rank.isdigit() and domain:
                ranking[domain.strip().lower()] = int(rank)
        meta.append({"date": day.isoformat(), "list_id": info["list_id"], "rows": len(ranking),
                     "providers": (info.get("configuration") or {}).get("providers")})
        ranks.append(ranking)
        time.sleep(1)  # the service is shared; one request a second
    return meta, ranks


def stable(ranks: list[dict[str, int]], min_present: int) -> dict[str, float]:
    """domain -> mean rank over the lists, for domains present in at least min_present lists."""
    seen: dict[str, list[int]] = {}
    for ranking in ranks:
        for domain, rank in ranking.items():
            seen.setdefault(domain, []).append(rank)
    return {d: sum(r) / len(r) for d, r in seen.items() if len(r) >= min_present}


def build(db, *, months: int = 12, top: int = 100_000, min_present: int | None = None, end: date | None = None, get=history.http_get) -> dict:
    end = end or date.today()
    meta, ranks = fetch_lists(month_starts(end, months), top, get)
    if not ranks:
        raise RuntimeError("no Tranco list was available")
    need = min(min_present or len(ranks), len(ranks))
    candidates = stable(ranks, need)
    clean, mixed = labels.Labels(db).screen(set(candidates))
    with db:
        db.execute("DELETE FROM benign WHERE set_name=?", (SET_NAME,))
        db.executemany("INSERT INTO benign(set_name, domain, rank, mixed) VALUES(?,?,?,?)",
                       [(SET_NAME, d, candidates[d], int(d in mixed)) for d in sorted(clean)])
        detail = {"source": "https://tranco-list.eu", "top": top, "lists": meta, "min_present": need,
                  "stable": len(candidates), "listed_excluded": len(candidates) - len(clean), "kept": len(clean), "mixed": len(mixed),
                  "note": "benign = in the Tranco top N in at least min_present monthly lists and never listed (itself or a parent) by any source held"}
        db.execute("INSERT OR REPLACE INTO datasets(name, kind, created, detail) VALUES(?,?,?,?)",
                   (SET_NAME, "benign", datetime.now(timezone.utc).isoformat(timespec="seconds"), json.dumps(detail, separators=(",", ":"))))
    return detail


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="fetch the Tranco lists and write the benign set")
    b.add_argument("--months", type=int, default=12)
    b.add_argument("--top", type=int, default=100_000)
    b.add_argument("--min-present", type=int, help="lists a domain must appear in (default: all of them)")
    args = parser.parse_args(argv)
    detail = build(store.connect(), months=args.months, top=args.top, min_present=args.min_present)
    ids = ", ".join(f"{m['date']}:{m['list_id']}" for m in detail["lists"])
    print(f"benign set {SET_NAME}: {detail['kept']:,} domains kept of {detail['stable']:,} stable "
          f"({detail['listed_excluded']:,} dropped for being listed, {detail['mixed']:,} mixed); Tranco lists {ids}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
