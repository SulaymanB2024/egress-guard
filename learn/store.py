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

Learned feeds (the only thing enforcement reads): FEEDS_DIR / f"learned-{layer}-{tier}.txt", one host per line after
"#" header lines. Consumers ignore every learned feed while FEEDS_DIR / "OFF" exists (kill switch).

Path: $EGRESS_LEARN_DB, else ~/Library/Application Support/egress-guard/learn/learn.sqlite3. Standard library only.
"""
from __future__ import annotations

import gzip
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Iterable

DEFAULT_DIR = Path("~/Library/Application Support/egress-guard/learn").expanduser()
LAYERS = ("dns", "proxy", "browser")
TIERS = ("T0", "T1", "T2", "T3")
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
"""


def learn_dir() -> Path:
    db = os.environ.get("EGRESS_LEARN_DB")
    return Path(db).expanduser().parent if db else DEFAULT_DIR


def db_path() -> Path:
    db = os.environ.get("EGRESS_LEARN_DB")
    return Path(db).expanduser() if db else DEFAULT_DIR / "learn.sqlite3"


def feeds_dir() -> Path:
    return learn_dir() / "feeds"


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = Path(path) if path else db_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(path, timeout=10)
    os.chmod(path, 0o600)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=10000")
    db.executescript(SCHEMA)
    return db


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


def record_snapshot(db: sqlite3.Connection, source: str, kind: str, domains: Iterable[str], *, date: str | None = None,
                    url: str | None = None, license: str | None = None, snapshots: Path | None = None) -> dict:
    """Diff today's feed against the last snapshot kept for it and record adds and removes in list_changes.

    The full current set is kept as one gzip file per source (snapshots/<source>.txt.gz); the database holds changes only.
    """
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}")
    date = date or today()
    snapshots = Path(snapshots) if snapshots else learn_dir() / "snapshots"
    snapshots.mkdir(parents=True, exist_ok=True, mode=0o700)
    current = {d.strip().lower().rstrip(".") for d in domains if d and d.strip() and not d.startswith("#")}
    file = snapshots / f"{source}.txt.gz"
    first = not file.exists()
    previous = set() if first else set(gzip.decompress(file.read_bytes()).decode().split("\n")) - {""}
    added, removed = (set(), set()) if first else (current - previous, previous - current)
    body = gzip.compress("\n".join(sorted(current)).encode(), mtime=0)
    if first:
        (snapshots / f"{source}.baseline.txt.gz").write_bytes(body)
    with db:
        db.executemany("INSERT OR IGNORE INTO list_changes(date, source, domain, change) VALUES(?,?,?,?)",
                       [(date, source, d, "add") for d in sorted(added)] + [(date, source, d, "remove") for d in sorted(removed)])
        db.execute("INSERT INTO list_sources(source, kind, url, license, baseline_date, last_snapshot, entries) VALUES(?,?,?,?,?,?,?) "
                   "ON CONFLICT(source) DO UPDATE SET kind=excluded.kind, url=coalesce(excluded.url, url), "
                   "license=coalesce(excluded.license, license), last_snapshot=excluded.last_snapshot, entries=excluded.entries",
                   (source, kind, url, license, date, date, len(current)))
    tmp = file.with_suffix(".tmp")
    tmp.write_bytes(body)
    os.replace(tmp, file)
    return {"source": source, "baseline": first, "added": len(added), "removed": len(removed), "entries": len(current)}


def baseline(source: str, snapshots: Path | None = None) -> set[str]:
    """Domains a feed listed when observation began (no lead time can be claimed on these)."""
    snapshots = Path(snapshots) if snapshots else learn_dir() / "snapshots"
    file = snapshots / f"{source}.baseline.txt.gz"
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
