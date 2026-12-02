"""Backfill label history from public sources, so lead time can be measured over months instead of waiting for them.

    python3 -B -m learn.history backfill [--sources NAME,...] [--months 24] [--weekly-weeks 26]
    python3 -B -m learn.history status
    python3 -B -m learn.history migrate     (one-off: turn hist:* rows written by an earlier version into snapshot files)

Each feed is kept as snapshot files under snapshots/hist/<feed>/<date>.txt.gz (learn/snapshots.py) with a hist:<feed>
source in list_sources / list_snapshots (live feeds keep their plain names, so live and backfilled history never mix): the
oldest snapshot is the baseline and the label reader derives every change from consecutive snapshots. Nothing is bulk-loaded
into the database. One writer, feeds one after another (downloads of the next snapshot overlap with recording the current),
and the job refuses to start when the disk has less than --min-free-gb free. Two ways to get the snapshots, both sparse
(single files, no clones) and both treated as data only:

  git      EasyList / EasyPrivacy (github.com/easylist/easylist, full history): monthly snapshots plus weekly ones for the
           recent weeks, each the repository at that date, host rules only. Allowlist rules (@@||host^) go to
           hist:<feed>-allow as benign "exception" events, which the backtest uses as hard negatives.
  wayback  HaGeZi pro.plus, tif, popupads (github.com/hagezi/dns-blocklists): the repository keeps no history (it was
           squashed to two commits on 2026-12-01 and is squashed regularly), so the snapshots are the Internet Archive's
           captures of the upstream raw files, one per capture date, ending with today's file. Captures are irregular, so
           add dates are only as precise as the gap between captures (store.snapshot_dates gives it); backtests report
           lead time with that uncertainty.

Resumable: a feed continues after its last recorded snapshot. Standard library only; GitHub API calls use the gh CLI when
it is installed (authenticated rate limit) and plain HTTPS otherwise.
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from learn import names, store

USER_AGENT = "egress-guard-learn/1 (local label history backfill)"
MAX_BYTES = 96 * 1024 * 1024
HAGEZI_RAW = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{}"
EASYLIST_REPO = "easylist/easylist"
_HEX = re.compile(r"[0-9a-f]{7,64}")


@dataclass(frozen=True)
class Feed:
    source: str
    kind: str
    method: str           # "wayback" | "git"
    license: str
    url: str
    live: str | None = None   # the live feed this one continues (for the report only)
    repo: str = ""
    prefix: str = ""          # git: directory holding the list's files
    skip: tuple[str, ...] = ()  # git: file name fragments to ignore (cosmetic filters)
    parse: str = "plain"      # "plain" | "adblock"


FEEDS = (
    Feed("hist:hagezi-pro.plus", "mixed", "wayback", "GPL-3.0", HAGEZI_RAW.format("pro.plus-onlydomains.txt"), live="hagezi-pro.plus"),
    Feed("hist:hagezi-tif", "malware", "wayback", "GPL-3.0", HAGEZI_RAW.format("tif-onlydomains.txt"), live="hagezi-tif-full"),
    Feed("hist:hagezi-popupads", "ad", "wayback", "GPL-3.0", HAGEZI_RAW.format("popupads-onlydomains.txt"), live="hagezi-popupads"),
    Feed("hist:easyprivacy", "tracker", "git", "GPL-3.0+ or CC BY-SA 3.0+", "https://github.com/easylist/easylist", live="easyprivacy",
         repo=EASYLIST_REPO, prefix="easyprivacy/", parse="adblock"),
    Feed("hist:easylist", "ad", "git", "GPL-3.0+ or CC BY-SA 3.0+", "https://github.com/easylist/easylist",
         repo=EASYLIST_REPO, prefix="easylist/", skip=("_hide",), parse="adblock"),
)
FEED_BY_NAME = {f.source.split(":", 1)[1]: f for f in FEEDS}


# --- network -----------------------------------------------------------------------------------------------------

def http_get(url: str, *, retries: int = 4, timeout: int = 240) -> bytes:
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError(f"{url} is larger than {MAX_BYTES >> 20} MiB")
            return gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403, 404, 410):
                raise
            last = exc
        except (urllib.error.URLError, TimeoutError, OSError, EOFError) as exc:
            last = exc
        time.sleep(2 ** attempt * 2)
    raise RuntimeError(f"GET {url} failed after {retries} tries: {last}")


def github(path: str):
    """JSON from the GitHub REST API: the gh CLI when present (authenticated), anonymous HTTPS otherwise."""
    if shutil.which("gh"):
        out = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=120)
        if out.returncode == 0:
            return json.loads(out.stdout)
        if "HTTP 404" in out.stderr:
            raise FileNotFoundError(path)
    return json.loads(http_get(f"https://api.github.com/{path}"))


# --- schedules ---------------------------------------------------------------------------------------------------

def schedule(end: date, months: int = 24, weekly_weeks: int = 26) -> list[date]:
    """Snapshot dates: the first of each month for `months` months, plus every Monday of the last `weekly_weeks` weeks,
    plus `end` itself. Finer recent snapshots date the adds that backtests measure more precisely."""
    out = {end}
    y, m = end.year, end.month
    for _ in range(months + 1):
        out.add(date(y, m, 1))
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    monday = end - timedelta(days=end.weekday())
    for i in range(weekly_weeks + 1 if weekly_weeks else 0):
        out.add(monday - timedelta(weeks=i))
    return sorted(d for d in out if d <= end)


# --- git feeds ---------------------------------------------------------------------------------------------------

def _commit_before(repo: str, day: date) -> tuple[str, str]:
    rows = github(f"repos/{repo}/commits?until={day.isoformat()}T23:59:59Z&per_page=1")
    if not rows:
        raise FileNotFoundError(f"{repo} has no commit on or before {day}")
    if not _HEX.fullmatch(rows[0]["sha"]):
        raise ValueError(f"unexpected commit id {rows[0]['sha']!r}")
    return rows[0]["sha"], rows[0]["commit"]["committer"]["date"]


def _list_files(feed: Feed, sha: str) -> list[tuple[str, str]]:
    tree = github(f"repos/{feed.repo}/git/trees/{sha}?recursive=1")
    return [(e["path"], e["sha"]) for e in tree["tree"]
            if e["type"] == "blob" and e["path"].startswith(feed.prefix) and e["path"].endswith(".txt")
            and not any(s in e["path"] for s in feed.skip)]


def _blob(feed: Feed, sha: str, path: str, blob: str, cache: Path) -> str:
    """Raw file at a commit; unchanged files (same blob id) are fetched once and shared by every snapshot."""
    if not (_HEX.fullmatch(blob) and _HEX.fullmatch(sha)):  # ids come from an API response: never build a path or URL from anything else
        raise ValueError(f"unexpected object id {blob!r} / {sha!r}")
    file = cache / f"{blob}.txt.gz"
    if file.exists():
        return gzip.decompress(file.read_bytes()).decode("utf-8", errors="replace")
    text = http_get(f"https://raw.githubusercontent.com/{feed.repo}/{sha}/{path}").decode("utf-8", errors="replace")
    tmp = file.with_suffix(".tmp")
    tmp.write_bytes(gzip.compress(text.encode(), mtime=0))
    tmp.replace(file)
    return text


def backfill_git(db, feed: Feed, dates: list[date], cache: Path, log) -> list[dict]:
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    allow_source = feed.source + "-allow"
    last = db.execute("SELECT last_snapshot FROM list_sources WHERE source=?", (feed.source,)).fetchone()
    last = last[0] if last else ""
    refs, seen = [], set()
    for day in dates:
        if day.isoformat() <= last:
            continue
        sha, committed = _commit_before(feed.repo, day)
        if sha in seen:
            continue
        seen.add(sha)
        files = _list_files(feed, sha)
        with ThreadPoolExecutor(6) as pool:
            texts = list(pool.map(lambda f: _blob(feed, sha, f[0], f[1], cache), files))
        blocks, allows = set(), set()
        for text in texts:
            b, a = names.parse_adblock(text)
            blocks |= b
            allows |= a
        r = store.record_history(db, feed.source, feed.kind, blocks, date=day.isoformat(), url=feed.url, license=feed.license)
        store.record_history(db, allow_source, "benign", allows, date=day.isoformat(), url=feed.url, license=feed.license)
        refs.append({"date": day.isoformat(), "ref": sha, "committed": committed, "entries": r["entries"], "allowed": len(allows)})
        log(f"{feed.source:24s} {day}  {sha[:8]}  {r['entries']:>8,}  " + ("baseline" if r["baseline"] else f"+{r['added']} -{r['removed']}")
            + f"   allow {len(allows):,}")
    return refs


# --- wayback feeds -----------------------------------------------------------------------------------------------

def wayback_captures(url: str, since: date) -> list[tuple[str, str]]:
    """(timestamp, digest) of every successful capture of url since a date, one per day, oldest first."""
    query = (f"http://web.archive.org/cdx/search/cdx?url={url.split('://', 1)[1]}&output=json&fl=timestamp,digest"
             f"&filter=statuscode:200&from={since.strftime('%Y%m%d')}")
    rows = json.loads(http_get(query))[1:]
    by_day = {}
    for ts, digest in rows:
        by_day[ts[:8]] = (ts, digest)
    return [by_day[k] for k in sorted(by_day)]


def backfill_wayback(db, feed: Feed, since: date, today: date, log, min_ratio: float = 0.2) -> list[dict]:
    last = db.execute("SELECT last_snapshot FROM list_sources WHERE source=?", (feed.source,)).fetchone()
    last = last[0] if last else ""
    captures = wayback_captures(feed.url, since)
    jobs = [(f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}", ts, d) for ts, d in captures] + [(today.isoformat(), "live", "")]
    todo, previous_digest = [], None
    for day, ts, digest in jobs:
        if day <= last or digest and digest == previous_digest:
            continue
        previous_digest = digest or previous_digest
        todo.append((day, ts))

    def fetch(job):
        day, ts = job
        url = feed.url if ts == "live" else f"https://web.archive.org/web/{ts}id_/{feed.url}"
        try:
            return names.parse_plain(http_get(url).decode("utf-8", errors="replace")), None
        except (RuntimeError, urllib.error.HTTPError, ValueError) as exc:
            return None, exc

    refs, previous_entries = [], None
    with ThreadPoolExecutor(1) as pool:  # the next download overlaps with recording the current snapshot; recording stays single-threaded
        pending = pool.submit(fetch, todo[0]) if todo else None
        for i, (day, ts) in enumerate(todo):
            domains, exc = pending.result()
            pending = pool.submit(fetch, todo[i + 1]) if i + 1 < len(todo) else None
            if exc:
                log(f"{feed.source:24s} {day}  skipped: {exc}")
                continue
            entries = len(domains)
            if entries < 1000 or (previous_entries and entries < previous_entries * min_ratio):
                log(f"{feed.source:24s} {day}  skipped: {entries:,} entries looks like a truncated capture (was {previous_entries})")
                continue
            r = store.record_history(db, feed.source, feed.kind, domains, date=day, url=feed.url, license=feed.license)
            previous_entries = entries
            refs.append({"date": day, "ref": ts, "entries": entries})
            log(f"{feed.source:24s} {day}  {ts:>14s}  {entries:>9,}  " + ("baseline" if r["baseline"] else f"+{r['added']} -{r['removed']}"))
    return refs


# --- driver ------------------------------------------------------------------------------------------------------

def backfill(feed: Feed, *, today: date, months: int, weekly_weeks: int, cache: Path, log=print) -> int:
    db = store.connect()
    try:
        since = schedule(today, months, 0)[0]
        if feed.method == "git":
            refs = backfill_git(db, feed, schedule(today, months, weekly_weeks), cache, log)
        else:
            refs = backfill_wayback(db, feed, since, today, log)
        detail = json.dumps({"method": feed.method, "url": feed.url, "months": months, "snapshots": refs}, separators=(",", ":"))
        with db:
            name = f"history:{feed.source}"
            prior = db.execute("SELECT detail FROM datasets WHERE name=?", (name,)).fetchone()
            if prior:  # keep earlier runs' provenance when a run resumes
                detail = json.dumps({**json.loads(prior[0]), "snapshots": json.loads(prior[0]).get("snapshots", []) + refs,
                                     "months": months}, separators=(",", ":"))
            db.execute("INSERT OR REPLACE INTO datasets(name, kind, created, detail) VALUES(?,?,?,?)",
                       (name, "label-history", datetime.now(timezone.utc).isoformat(timespec="seconds"), detail))
        return len(refs)
    finally:
        db.close()


def status(db) -> None:
    from learn import snapshots
    rows = db.execute("SELECT source, kind, baseline_date, last_snapshot, entries FROM list_sources WHERE source LIKE 'hist:%' ORDER BY source").fetchall()
    for source, kind, first, last, entries in rows:
        dates = store.snapshot_dates(db, source)
        gaps = [(date.fromisoformat(b) - date.fromisoformat(a)).days for a, b in zip(dates, dates[1:])]
        mb = snapshots.Series(source).size() / 1e6
        print(f"{source:28s} {kind:8s} {first}..{last}  {len(dates):>3} snapshots  max gap {max(gaps, default=0):>3} d  "
              f"{entries or 0:>9,} entries  {mb:,.0f} MB")
    if not rows:
        print("no backfilled history yet: python3 -B -m learn.history backfill")


def migrate(db, log=print) -> dict:
    """Turn hist:* rows written by an earlier version (baseline file + one row per add/remove) into snapshot files, check each
    result against the last snapshot that version kept, then drop the rows. Needs no network. Dropping and recreating the
    table frees the space in one cheap step (a million-row DELETE would write a multi-GB write-ahead log); `VACUUM` then
    returns the pages to the disk."""
    import gzip
    from learn import snapshots
    store.require_free(5, "history migration")
    sources = [r[0] for r in db.execute("SELECT DISTINCT source FROM list_changes WHERE source LIKE 'hist:%' ORDER BY source")]
    sources += [s for (s,) in db.execute("SELECT source FROM list_sources WHERE source LIKE 'hist:%'") if s not in sources]
    snap_dir = store.learn_dir() / "snapshots"
    report = {}
    for source in sources:
        series = snapshots.Series(source)
        if series.exists():
            log(f"{source}: already files, skipped")
            continue
        base_file = snap_dir / f"{store.snapshot_name(source)}.baseline.txt.gz"
        members = set(gzip.decompress(base_file.read_bytes()).decode().split("\n")) - {""}
        dates = store.snapshot_dates(db, source)
        base_date = dates[0]
        series.write(base_date, members)
        for date_ in dates[1:]:  # one date's rows at a time: a feed can hold millions of rows in all
            for domain, change in db.execute("SELECT domain, change FROM list_changes WHERE date=? AND source=?", (date_, source)).fetchall():
                members.add(domain) if change == "add" else members.discard(domain)
            series.write(date_, members)
        extra = db.execute("SELECT count(*) FROM list_changes WHERE source=? AND date>?", (source, dates[-1])).fetchone()[0]
        if extra:
            raise RuntimeError(f"{source}: {extra} change rows are dated after its last snapshot; nothing was dropped")
        last_file = snap_dir / f"{store.snapshot_name(source)}.txt.gz"
        if last_file.exists():
            kept = set(gzip.decompress(last_file.read_bytes()).decode().split("\n")) - {""}
            if kept != members:
                raise RuntimeError(f"{source}: replaying the rows gives {len(members):,} names but the last snapshot kept has {len(kept):,}; nothing was dropped")
        report[source] = {"snapshots": len(series.dates()), "entries": len(members), "mb": round(series.size() / 1e6, 1)}
        log(f"{source}: {len(series.dates())} snapshot files, {len(members):,} names at {dates[-1]}, {series.size() / 1e6:,.0f} MB")
    rows = db.execute("SELECT count(*) FROM list_changes WHERE source LIKE 'hist:%'").fetchone()[0]
    if rows:
        log(f"dropping {rows:,} hist change rows")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.execute("BEGIN IMMEDIATE")  # one atomic step: no other process ever sees the table missing
        try:
            live = [r[0] for r in db.execute("SELECT source FROM list_sources WHERE source NOT LIKE 'hist:%'")]
            marks = ",".join("?" * len(live))  # by source, so the index answers it without scanning every history row while writers wait
            db.execute(f"CREATE TABLE list_changes_keep AS SELECT date, source, domain, change FROM list_changes WHERE source IN ({marks})", live)
            db.execute("DROP TABLE list_changes")
            db.execute("CREATE TABLE list_changes(date TEXT NOT NULL, source TEXT NOT NULL, domain TEXT NOT NULL, "
                       "change TEXT NOT NULL CHECK(change IN ('add', 'remove')), PRIMARY KEY(source, domain, date, change))")
            db.execute("INSERT INTO list_changes SELECT date, source, domain, change FROM list_changes_keep")
            db.execute("DROP TABLE list_changes_keep")
            db.execute("CREATE INDEX list_changes_domain ON list_changes(domain)")
            db.execute("CREATE INDEX list_changes_date ON list_changes(date)")
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for source in report:
        for suffix in (".baseline.txt.gz", ".txt.gz"):
            (snap_dir / f"{store.snapshot_name(source)}{suffix}").unlink(missing_ok=True)
    log("vacuum")
    store.require_free(2, "VACUUM")
    db.execute("VACUUM")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("backfill", help="fetch and record history for the chosen feeds")
    b.add_argument("--sources", default=",".join(FEED_BY_NAME), help="comma list of: " + ", ".join(FEED_BY_NAME))
    b.add_argument("--months", type=int, default=24)
    b.add_argument("--weekly-weeks", type=int, default=26, help="git feeds also get a snapshot every Monday of these last weeks")
    b.add_argument("--min-free-gb", type=float, default=30.0, help="refuse to start with less free disk than this")
    b.add_argument("--cache", type=Path, help="where unchanged git files are kept (default: <learn dir>/history-cache)")
    sub.add_parser("status", help="show what has been backfilled")
    sub.add_parser("migrate", help="convert hist:* rows from an earlier version into snapshot files, then drop the rows and VACUUM")
    args = parser.parse_args(argv)
    if args.command == "status":
        status(store.connect_readonly())
        return 0
    if args.command == "migrate":
        migrate(store.connect())
        status(store.connect_readonly())
        return 0
    chosen = []
    for name in (n.strip() for n in args.sources.split(",") if n.strip()):
        if name not in FEED_BY_NAME:
            parser.error(f"unknown source {name!r}")
        chosen.append(FEED_BY_NAME[name])
    store.require_free(args.min_free_gb, "label history backfill")
    cache = args.cache or store.learn_dir() / "history-cache"
    today = date.today()
    failed = 0
    for feed in chosen:  # one writer, one feed at a time
        try:
            backfill(feed, today=today, months=args.months, weekly_weeks=args.weekly_weeks, cache=cache, log=lambda s: print(s, flush=True))
        except Exception as exc:  # one feed failing must not stop the others
            print(f"{feed.source}: FAILED {type(exc).__name__}: {exc}", flush=True)
            failed += 1
    status(store.connect_readonly())
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
