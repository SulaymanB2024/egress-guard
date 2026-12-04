"""Shared local store for Egress Guard's learning loop (docs/learning-system.md).

One SQLite file, written by the DNS, proxy and browser layers and read by offline training and evaluation. It holds
aggregates, never one row per request: the request path stays a set lookup, and learning happens in batch jobs.

Tables
  list_sources   each label feed: what it labels (tracker, ad, malware, phishing, benign) and its last snapshot.
  list_changes   every domain added to or removed from a feed after its baseline, by date. Lead time against the lists
                 is measured from this, so every day it runs is a day of label history kept. The first snapshot of a feed
                 is its baseline: kept whole in snapshots/<source>.baseline.txt.gz (listed before observation began),
                 with no rows here, so the database stays small.
  observations   one row per (day, layer, actor, host): how often a host was contacted, how often it was blocked, and
                 layer-specific features as JSON. actor is the process (proxy), the top-level site (browser) or the
                 client (dns).
  feedback       breakage and user signals: allow, undo, pause, relax, exception, user_block, retry_storm,
                 reload_after_block, blocked_still_working. The only labels for "blocking hurt me".
  predictions    model scores per host with the tier they map to (T0 shadow, T1 strip, T2 block third-party
                 subresources, T3 DNS sinkhole).
  promotions     every tier change of a learned host, with the reason. Demotions keep a host out of later promotion.
  metrics        daily numbers for the weekly report.
  list_snapshots every date a feed was snapshotted (live runs and backfilled history). The gap between two dates is how
                 precisely an add is dated: a domain first seen on a snapshot was added some time after the one before.
  datasets       provenance of derived sets (a Tranco list ID, the months used), one row per named set.
  benign         domains known not to be trackers or threats, by named set (see learn/benign.py).

Sources named hist:<feed> are backfilled from public history (learn/history.py); live feeds keep their plain names, so
live and backfilled history never mix. Live changes are rows here; hist snapshots are gzip files under snapshots/hist/<feed>/
(learn/snapshots.py), because a churny feed would add millions of rows. Both are read through learn/labels.py. The database is
meant to stay small (tens of MB): never bulk-load into it, commit writes in chunks, and never hold a read open while writing.

Learned feeds (the only thing enforcement reads): FEEDS_DIR / f"learned-{layer}-{tier}.txt", one host per line after
"#" header lines. Consumers ignore every learned feed while FEEDS_DIR / "OFF" exists (kill switch).

Path: $EGRESS_LEARN_DB, else ~/Library/Application Support/egress-guard/learn/learn.sqlite3. Standard library only.
"""
from __future__ import annotations

import gzip
import json
import os
import shutil
import sqlite3
import time
import urllib.parse
from pathlib import Path
from typing import Iterable

DEFAULT_DIR = Path("~/Library/Application Support/egress-guard/learn").expanduser()
LAYERS = ("dns", "proxy", "browser")
TIERS = ("T0", "T1", "T2", "T3")
CHUNK = 50_000  # rows per commit when recording a snapshot
KINDS = ("tracker", "ad", "malware", "phishing", "benign", "mixed")
SIGNALS = ("allow", "undo", "pause", "relax", "exception", "user_block", "retry_storm", "reload_after_block",
           "blocked_still_working")

SCHEMA = """
CREATE TABLE IF NOT EXISTS list_sources(
  source TEXT PRIMARY KEY, kind TEXT NOT NULL, url TEXT, license TEXT, baseline_date TEXT, last_snapshot TEXT, entries INTEGER);
CREATE TABLE IF NOT EXISTS list_changes(
  date TEXT NOT NULL, source TEXT NOT NULL, domain TEXT NOT NULL,
  change TEXT NOT NULL CHECK(change IN ('add', 'remove')),
  PRIMARY KEY(source, domain, date, change));
CREATE INDEX IF NOT EXISTS list_changes_domain ON list_changes(domain);
CREATE INDEX IF NOT EXISTS list_changes_date ON list_changes(date);
CREATE TABLE IF NOT EXISTS observations(
  day TEXT NOT NULL, layer TEXT NOT NULL CHECK(layer IN ('dns', 'proxy', 'browser')), actor TEXT NOT NULL,
  host TEXT NOT NULL, site TEXT, count INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0, features TEXT,
  PRIMARY KEY(day, layer, actor, host));
CREATE INDEX IF NOT EXISTS observations_host ON observations(host);
CREATE TABLE IF NOT EXISTS feedback(
  ts REAL NOT NULL, layer TEXT NOT NULL, site TEXT, host TEXT NOT NULL, signal TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS feedback_host ON feedback(host);
CREATE TABLE IF NOT EXISTS predictions(
  model TEXT NOT NULL, version TEXT NOT NULL, host TEXT NOT NULL, score REAL NOT NULL,
  tier TEXT NOT NULL CHECK(tier IN ('T0', 'T1', 'T2', 'T3')), reasons TEXT, created REAL NOT NULL,
  PRIMARY KEY(model, version, host));
CREATE TABLE IF NOT EXISTS promotions(
  ts REAL NOT NULL, host TEXT NOT NULL, layer TEXT NOT NULL, tier TEXT NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('promote', 'demote', 'hold')), model TEXT, why TEXT);
CREATE INDEX IF NOT EXISTS promotions_host ON promotions(host);
CREATE TABLE IF NOT EXISTS metrics(day TEXT NOT NULL, name TEXT NOT NULL, value REAL NOT NULL, PRIMARY KEY(day, name));
CREATE TABLE IF NOT EXISTS list_snapshots(source TEXT NOT NULL, date TEXT NOT NULL, entries INTEGER, PRIMARY KEY(source, date));
CREATE TABLE IF NOT EXISTS datasets(name TEXT PRIMARY KEY, kind TEXT NOT NULL, created TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS benign(
  set_name TEXT NOT NULL, domain TEXT NOT NULL, rank REAL, mixed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(set_name, domain)) WITHOUT ROWID;
"""


def learn_dir() -> Path:
    db = os.environ.get("EGRESS_LEARN_DB")
    return Path(db).expanduser().parent if db else DEFAULT_DIR


def db_path() -> Path:
    db = os.environ.get("EGRESS_LEARN_DB")
    return Path(db).expanduser() if db else DEFAULT_DIR / "learn.sqlite3"


def feeds_dir() -> Path:
    return learn_dir() / "feeds"


def connect(path: Path | None = None, *, timeout: float = 10) -> sqlite3.Connection:
    path = Path(path) if path else db_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(path, timeout=timeout)
    os.chmod(path, 0o600)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
    db.execute("PRAGMA journal_size_limit=268435456")  # a big write must not leave a multi-GB write-ahead log behind
    db.executescript(SCHEMA)
    if db.execute("SELECT 1 FROM list_sources LIMIT 1").fetchone() and not db.execute("SELECT 1 FROM list_snapshots LIMIT 1").fetchone():
        with db:  # feeds recorded before list_snapshots existed: their baseline and last snapshot dates are known (a write, so only once)
            db.execute("INSERT OR IGNORE INTO list_snapshots(source, date, entries) SELECT source, baseline_date, NULL FROM list_sources "
                       "WHERE baseline_date IS NOT NULL")
            db.execute("INSERT OR IGNORE INTO list_snapshots(source, date, entries) SELECT source, last_snapshot, entries FROM list_sources "
                       "WHERE last_snapshot IS NOT NULL")
    return db


def connect_readonly(path: Path | None = None) -> sqlite3.Connection:
    """A read-only connection for evaluation and reports: it cannot write, cannot create the schema, and never holds a
    transaction open (autocommit), so a long backtest cannot pin the write-ahead log that live writers need to checkpoint."""
    path = Path(path) if path else db_path()
    db = sqlite3.connect("file:" + urllib.parse.quote(str(path)) + "?mode=ro", uri=True, timeout=10, isolation_level=None)
    db.execute("PRAGMA busy_timeout=10000")
    return db


def free_gb(path: Path | None = None) -> float:
    target = Path(path) if path else learn_dir()
    while not target.exists() and target != target.parent:
        target = target.parent
    usage = shutil.disk_usage(target)
    return usage.free / 1e9


def require_free(min_gb: float, job: str = "this job", path: Path | None = None) -> float:
    """Abort (RuntimeError) when the disk holding the store has less than min_gb free; returns the free space in GB."""
    free = free_gb(path)
    if free < min_gb:
        raise RuntimeError(f"{job} needs at least {min_gb:g} GB free on the store's disk, found {free:.1f} GB: not starting")
    return free


def today() -> str:
    return time.strftime("%Y-%m-%d")


def _merge(old: dict, new: dict) -> dict:
    """Numbers add, except keys ending in _min / _max (kept as the minimum / maximum, e.g. first_ts_min, last_ts_max);
    nested objects merge; anything else takes the newer value."""
    out = dict(old)
    for key, value in new.items():
        prior = out.get(key)
        number = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)  # noqa: E731
        if isinstance(value, dict):
            out[key] = _merge(prior if isinstance(prior, dict) else {}, value)
        elif not number(value):
            out[key] = value
        elif key.endswith("_min"):
            out[key] = min(prior, value) if number(prior) else value
        elif key.endswith("_max"):
            out[key] = max(prior, value) if number(prior) else value
        else:
            out[key] = (prior if number(prior) else 0) + value
    return out


def add_observations(db: sqlite3.Connection, rows: Iterable[dict]) -> int:
    """Add counts and merge features. Each row: day, layer, actor, host, [site, count, blocked, features]."""
    n = 0
    with db:
        for row in rows:
            if row["layer"] not in LAYERS:
                raise ValueError(f"unknown layer {row['layer']!r}")
            key = (row.get("day") or today(), row["layer"], str(row["actor"])[:200], str(row["host"]).lower()[:253])
            prior = db.execute("SELECT features FROM observations WHERE day=? AND layer=? AND actor=? AND host=?", key).fetchone()
            features = row.get("features") or {}
            if prior and prior[0]:
                features = _merge(json.loads(prior[0]), features)
            db.execute(
                "INSERT INTO observations(day, layer, actor, host, site, count, blocked, features) VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(day, layer, actor, host) DO UPDATE SET count = count + excluded.count, "
                "blocked = blocked + excluded.blocked, site = coalesce(excluded.site, site), features = excluded.features",
                (*key, row.get("site"), int(row.get("count", 0)), int(row.get("blocked", 0)),
                 json.dumps(features, separators=(",", ":"), sort_keys=True) if features else None))
            n += 1
    return n


def add_feedback(db: sqlite3.Connection, layer: str, host: str, signal: str, site: str | None = None,
                 detail: str | None = None, ts: float | None = None) -> None:
    if layer not in LAYERS or signal not in SIGNALS:
        raise ValueError(f"unknown layer or signal: {layer!r} {signal!r}")
    with db:
        db.execute("INSERT INTO feedback(ts, layer, site, host, signal, detail) VALUES(?,?,?,?,?,?)",
                   (ts or time.time(), layer, site, host.lower(), signal, detail))


def snapshot_name(source: str) -> str:
    """File stem for a source's snapshot files ("hist:hagezi-tif" -> "hist_hagezi-tif"); plain names are unchanged."""
    return source.replace(":", "_").replace("/", "_")


def snapshot_dates(db: sqlite3.Connection, source: str) -> list[str]:
    """Every date this source was snapshotted, oldest first."""
    return [r[0] for r in db.execute("SELECT date FROM list_snapshots WHERE source=? ORDER BY date", (source,))]


def record_snapshot(db: sqlite3.Connection, source: str, kind: str, domains: Iterable[str], *, date: str | None = None,
                    url: str | None = None, license: str | None = None, snapshots: Path | None = None) -> dict:
    """Diff today's feed against the last snapshot kept for it and record adds and removes in list_changes.

    The full current set is kept as one gzip file per source (snapshots/<source>.txt.gz); the database holds changes only.
    """
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}")
    if source.startswith("hist:"):
        raise ValueError(f"{source}: backfilled history is recorded as files with store.record_history")
    date = date or today()
    snapshots = Path(snapshots) if snapshots else learn_dir() / "snapshots"
    snapshots.mkdir(parents=True, exist_ok=True, mode=0o700)
    current = {d.strip().lower().rstrip(".") for d in domains if d and d.strip() and not d.startswith("#")}
    file = snapshots / f"{snapshot_name(source)}.txt.gz"
    first = not file.exists()
    last = None if first else db.execute("SELECT last_snapshot FROM list_sources WHERE source=?", (source,)).fetchone()
    if last and last[0] and date < last[0]:
        raise ValueError(f"{source}: snapshot dated {date} is older than the last one ({last[0]}); history is recorded in order")
    previous = set() if first else set(gzip.decompress(file.read_bytes()).decode().split("\n")) - {""}
    added, removed = (set(), set()) if first else (current - previous, previous - current)
    body = gzip.compress("\n".join(sorted(current)).encode(), mtime=0)
    if first:
        (snapshots / f"{snapshot_name(source)}.baseline.txt.gz").write_bytes(body)
    rows = [(date, source, d, "add") for d in sorted(added)] + [(date, source, d, "remove") for d in sorted(removed)]
    for i in range(0, len(rows), CHUNK):  # small commits: a big snapshot must not become one huge write-ahead-log transaction
        with db:
            db.executemany("INSERT OR IGNORE INTO list_changes(date, source, domain, change) VALUES(?,?,?,?)", rows[i:i + CHUNK])
        if len(rows) > CHUNK:
            db.execute("PRAGMA wal_checkpoint(PASSIVE)")
    with db:
        db.execute("INSERT INTO list_sources(source, kind, url, license, baseline_date, last_snapshot, entries) VALUES(?,?,?,?,?,?,?) "
                   "ON CONFLICT(source) DO UPDATE SET kind=excluded.kind, url=coalesce(excluded.url, url), "
                   "license=coalesce(excluded.license, license), last_snapshot=excluded.last_snapshot, entries=excluded.entries",
                   (source, kind, url, license, date, date, len(current)))
        db.execute("INSERT OR REPLACE INTO list_snapshots(source, date, entries) VALUES(?,?,?)", (source, date, len(current)))
    tmp = file.with_suffix(".tmp")
    tmp.write_bytes(body)
    os.replace(tmp, file)
    return {"source": source, "baseline": first, "added": len(added), "removed": len(removed), "entries": len(current)}


def record_history(db: sqlite3.Connection, source: str, kind: str, domains: Iterable[str], *, date: str, url: str | None = None,
                   license: str | None = None, root: Path | None = None) -> dict:
    """Record one backfilled snapshot of a hist:<feed> source as a file (learn/snapshots.py) plus its list_sources and
    list_snapshots rows. The oldest snapshot is the baseline; no change rows are written."""
    from learn import snapshots
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}")
    series = snapshots.Series(source, root)
    dates = series.dates()
    current = {d.strip().lower().rstrip(".") for d in domains if d and d.strip() and not d.startswith("#")}
    added = removed = 0
    if dates:
        previous = series.names(dates[-1])
        added, removed = len(current - previous), len(previous - current)
    series.write(date, current)
    with db:
        db.execute("INSERT INTO list_sources(source, kind, url, license, baseline_date, last_snapshot, entries) VALUES(?,?,?,?,?,?,?) "
                   "ON CONFLICT(source) DO UPDATE SET kind=excluded.kind, url=coalesce(excluded.url, url), "
                   "license=coalesce(excluded.license, license), last_snapshot=excluded.last_snapshot, entries=excluded.entries",
                   (source, kind, url, license, date, date, len(current)))
        db.execute("INSERT OR REPLACE INTO list_snapshots(source, date, entries) VALUES(?,?,?)", (source, date, len(current)))
    return {"source": source, "baseline": not dates, "added": added, "removed": removed, "entries": len(current)}


def baseline(source: str, snapshots: Path | None = None) -> set[str]:
    """Domains a feed listed when observation began (no lead time can be claimed on these)."""
    snapshots = Path(snapshots) if snapshots else learn_dir() / "snapshots"
    file = snapshots / f"{snapshot_name(source)}.baseline.txt.gz"
    return set(gzip.decompress(file.read_bytes()).decode().split("\n")) - {""} if file.exists() else set()


def write_feed(layer: str, tier: str, hosts: Iterable[str], *, model: str, why: str = "") -> Path:
    """Atomically publish a learned feed for one layer and tier."""
    if layer not in LAYERS or tier not in TIERS:
        raise ValueError(f"unknown layer or tier: {layer!r} {tier!r}")
    out = feeds_dir()
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    names = sorted({h.strip().lower() for h in hosts if h and h.strip()})
    body = [f"# learned-{layer}-{tier}: generated {time.strftime('%Y-%m-%dT%H:%M:%S%z')} by {model}", f"# {why}".rstrip(),
            f"# {len(names)} hosts; ignored while {out / 'OFF'} exists", *names, ""]
    path = out / f"learned-{layer}-{tier}.txt"
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(body))
    os.replace(tmp, path)
    return path


def read_feed(layer: str, tier: str) -> set[str]:
    """What an enforcing layer loads: empty while the kill switch is on or the feed is missing."""
    out = feeds_dir()
    path = out / f"learned-{layer}-{tier}.txt"
    if (out / "OFF").exists() or not path.exists():
        return set()
    return {line.strip() for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")}
