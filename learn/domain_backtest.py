"""Lead-time backtest of the domain learner on this Mac's hosts (standard library side; the model step runs in
learn/env as `domain_model.py backtest`).

Labels are the lists as they were on date D: feeds with recorded history in the store (`--store-source`, e.g.
hist:easyprivacy) and lists kept as two dated files (`--file-source NAME BEFORE AFTER`, e.g. an older backup and
today's copy). Features use only what was known on D: hosts first seen before D, and neighbour and sibling labels
from the lists on D. The test is the hosts those lists added after D: would the model have flagged them, and how
many days before the list did? A store feed's add date is the first snapshot that holds the name (an upper bound);
a file source's add date is only known to lie between its two dates, so both bounds are reported.

    python3 -B -m learn.domain_backtest --date 2026-11-16 --end 2026-12-01 --store-source hist:easyprivacy \\
        --store-source hist:easylist --file-source hagezi-pro OLD.txt NEW.txt --ledger COPY --out DIR
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn import domain_features, domain_infra, domain_sources, store  # noqa: E402
from learn.domain_names import ancestors, norm_host  # noqa: E402


def file_names(path: Path) -> set[str]:
    return {h for h in (norm_host(x.split("#", 1)[0]) for x in path.read_text(errors="ignore").splitlines()) if h}


def snapshot_dates(db, source: str, after: str, end: str) -> list[str]:
    return [d for (d,) in db.execute("SELECT date FROM list_snapshots WHERE source=? AND date>? AND date<=? "
                                     "ORDER BY date", (source, after, end))] if db.execute(
        "SELECT name FROM sqlite_master WHERE name='list_snapshots'").fetchone() else [end]


def listed(host: str, names: set[str]) -> bool:
    return host in names or any(a in names for a in ancestors(host))


def build(args) -> Path:
    real_domain = domain_sources.domain_dir()
    real_side = domain_sources.side_connect()
    real_db = store.connect()
    cutoff = time.mktime(time.strptime(args.date, "%Y-%m-%d"))
    hosts = domain_sources.collect_hosts(args.ledger, domain_sources.dns_log_paths(), real_db, real_side)
    hosts = {h: r for h, r in hosts.items() if r["first_seen"] < cutoff}
    wanted = {a for h in hosts for a in ancestors(h)} | set(hosts)

    then: set[str] = set()                         # names any chosen list carried on D
    add_hi: dict[str, str] = {}                    # host -> first date a list is seen holding it after D
    add_lo: dict[str, str] = {}                    # host -> the date before that (lower bound of the add date)
    for source in args.store_source:
        dates = [args.date] + snapshot_dates(real_db, source, args.date, args.end)
        member = domain_sources.history_membership(real_db, source, wanted, dates)
        then |= member[args.date]
        for prev, day in zip(dates, dates[1:]):
            for h in hosts:
                if h not in add_hi and listed(h, member[day]) and not listed(h, member[args.date]):
                    add_hi[h], add_lo[h] = day, prev
    for name, before, after in args.file_source:
        old, new = file_names(Path(before)) & wanted, file_names(Path(after)) & wanted
        then |= old
        for h in hosts:
            if listed(h, new) and not listed(h, old) and (h not in add_hi or args.end < add_hi[h]):
                add_hi[h], add_lo[h] = args.end, args.date

    tranco = domain_sources.load_tranco(real_domain / "tranco-top-1m.csv.zip")
    asn = domain_infra.AsnDb(real_domain / "ip2asn-combined.tsv.gz")
    others = {s: k for s, k in domain_sources.label_sources(real_db).items()
              if not s.startswith("hist:") and s not in args.exclude_other}
    other_index = domain_sources.ListIndex(others, hosts)  # today's other feeds: "union of other lists" baseline
    saved = os.environ.get("EGRESS_LEARN_DB")
    with tempfile.TemporaryDirectory() as tmp:
        # A private store whose only feed is "the chosen lists on D", so every label-derived feature is as of D.
        os.environ["EGRESS_LEARN_DB"] = str(Path(tmp) / "learn.sqlite3")
        (Path(tmp) / "domain").symlink_to(real_domain)
        db = store.connect()
        store.record_snapshot(db, "lists-then", "mixed", sorted(then), date=args.date)
        rows = domain_features.build_rows(hosts, [], db=db, side=real_side, tranco=tranco, asn=asn, now=cutoff,
                                          cutoff=cutoff)
        db.close()
        if saved is None:
            os.environ.pop("EGRESS_LEARN_DB", None)
        else:
            os.environ["EGRESS_LEARN_DB"] = saved
    for row in rows:
        h = row["host"]
        row["y_later"] = int(row["y_tracker"] or h in add_hi)
        row["added_hi"], row["added_lo"] = add_hi.get(h), add_lo.get(h)
        row["other_lists"] = sorted(other_index.listed_by(h))
    args.out.mkdir(parents=True, exist_ok=True)
    path = domain_features.write_rows(rows, args.out / f"backtest-{args.date}.jsonl.gz")
    print(f"{path}: {len(rows)} hosts first seen before {args.date}, {sum(r['y_tracker'] for r in rows)} listed then, "
          f"{len(add_hi)} added by {args.end}")
    return path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--date", required=True, help="D: labels and features as of this date")
    ap.add_argument("--end", required=True, help="adds up to this date are the test")
    ap.add_argument("--store-source", action="append", default=[], help="a feed with history in the store")
    ap.add_argument("--file-source", nargs=3, action="append", default=[], metavar=("NAME", "BEFORE", "AFTER"))
    ap.add_argument("--exclude-other", action="append", default=["hagezi-pro.plus"],
                    help="today's feeds that contain a file source (left out of the other-lists baseline)")
    ap.add_argument("--ledger", type=Path, required=True, help="a copy of the guard ledger")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    build(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
