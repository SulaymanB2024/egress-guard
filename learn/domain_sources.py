"""Inputs for the domain learner: which hosts this Mac contacted, what the lists and the DNS filter say about them,
and the public reference data (HaGeZi NRD, Tranco, ip2asn) kept as local, dated copies. Standard library only.

Live databases are never read in place: the guard ledger is copied with SQLite's backup API first, because live reads
hit the guard's write locks.
"""
from __future__ import annotations

import calendar
from contextlib import closing
import gzip
import io
import json
import os
import re
import sqlite3
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse
import zipfile
from pathlib import Path
from typing import Iterable

from learn import domain_infra, store
from learn.domain_names import ancestors, norm_host

STATE = Path("~/Library/Application Support/egress-guard").expanduser()
LEDGER = STATE / "ledger.sqlite3"
DNS_ROOT = Path("/Library/Application Support/egress-guard-dns")
DNS_LOG_DIR = DNS_ROOT / "log"
DNS_LISTS = DNS_ROOT / "lists"

# Label feeds recorded by learn/record_labels.py, by head. "mixed" feeds hold ads and trackers.
TRACKER_KINDS = ("tracker", "ad", "mixed")
MALWARE_KINDS = ("malware", "phishing")
EXACT_SOURCES = frozenset({"adguard-cname-trackers", "adguard-cname-ads"})  # CNAME alias lists match exactly

USER_AGENT = "egress-guard-learn/0.1 (+local list refresh)"
NRD_BASE = "https://raw.githubusercontent.com/hagezi/nrd/main/domains/"
# HaGeZi NRD windows (days before the list date) -> file. Base data Stamus Labs; GPL-3.0.
NRD_WINDOWS = (("nrd7", 1, 7), ("nrd14-8", 8, 14), ("nrd21-15", 15, 21), ("nrd28-22", 22, 28), ("nrd35-29", 29, 35))
DGA_FILE = "dga7"
NRD_KEEP_DAYS = 60
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
IP2ASN_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
DAY = 86400.0


def domain_dir() -> Path:
    path = store.learn_dir() / "domain"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


SIDE_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts(host TEXT PRIMARY KEY, first_seen REAL NOT NULL, last_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS reg_estimate(
  registrable TEXT PRIMARY KEY, reg_lo TEXT, reg_hi TEXT, dga INTEGER NOT NULL DEFAULT 0, matched TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS infra(
  host TEXT PRIMARY KEY, resolved REAL NOT NULL, rcode INTEGER NOT NULL, cnames TEXT, ips TEXT, via TEXT);
CREATE TABLE IF NOT EXISTS private_destinations(host TEXT PRIMARY KEY);
"""


def side_connect(path: Path | None = None) -> sqlite3.Connection:
    """The domain workstream's own cache (resolutions, registration estimates, first-seen times), kept apart from
    the shared store so its schema stays the labels workstream's."""
    path = Path(path) if path else domain_dir() / "domain.sqlite3"
    db = sqlite3.connect(path, timeout=10)
    os.chmod(path, 0o600)
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SIDE_SCHEMA)
    return db


# ---------------------------------------------------------------- hosts this Mac contacted

def backup_sqlite(src: Path, dst: Path) -> Path:
    """Publish a self-contained snapshot; close both handles before another process can read it.

    SQLite connection context managers commit, but do not close. Leaving the backup
    open in WAL mode made later reads depend on temporary side files. Build a new
    snapshot beside the destination, checkpoint it to DELETE mode, then replace the
    last good snapshot only after the copy has completed. Never alter the live DB.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=".ledger-snapshot-", suffix=".sqlite3", dir=dst.parent)
    os.close(descriptor)
    pending = Path(name)
    deadline = time.monotonic() + 30

    def progress(_status, _remaining, _total):
        if time.monotonic() > deadline:
            raise TimeoutError("Ledger snapshot exceeded its deadline")

    try:
        uri = "file:" + urllib.parse.quote(str(src.resolve())) + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as live:
            with closing(sqlite3.connect(pending)) as copy:
                live.backup(copy, pages=4096, sleep=0.01, progress=progress)
                copy.execute("PRAGMA journal_mode=DELETE")
        os.chmod(pending, 0o600)
        os.replace(pending, dst)
    finally:
        # Only the new temporary files belong to this attempted snapshot.
        for path in (pending, Path(name + "-wal"), Path(name + "-shm"), Path(name + "-journal")):
            path.unlink(missing_ok=True)
    return dst


def new_record(host: str) -> dict:
    return {"host": host, "first_seen": None, "last_seen": None, "days": set(), "count": 0, "processes": set(),
            "sources": set(), "sites": set(), "http": {"n": 0, "post": 0, "beacon_path": 0, "tiny": 0, "s204": 0},
            "obs": {"beacon": 0.0, "requests": 0.0, "third_party": 0.0}, "private_destination": False}


# These fields describe the destination, never the DNS client's or browser actor's address.
DESTINATION_IP_FIELDS = ("resolved_ip", "resolved_ips", "destination_ip", "destination_ips", "server_ip")


def _address_evidence(record: dict, value) -> None:
    """Keep a local exclusion flag, not another copy of destination addresses. Never resolves a hostname."""
    if isinstance(value, str):
        if domain_infra.non_public_ip(value):
            record["private_destination"] = True
            return
        try:
            value = json.loads(value)
        except ValueError:
            return
    if isinstance(value, (list, tuple)):
        if any(domain_infra.non_public_ip(ip) for ip in value if isinstance(ip, str)):
            record["private_destination"] = True


def _seen(rec: dict, ts: float | None, n: int = 0, process: str | None = None, source: str | None = None) -> None:
    if ts:
        rec["first_seen"] = ts if rec["first_seen"] is None else min(rec["first_seen"], ts)
        rec["last_seen"] = ts if rec["last_seen"] is None else max(rec["last_seen"], ts)
        rec["days"].add(time.strftime("%Y-%m-%d", time.localtime(ts)))
    rec["count"] += int(n or 0)
    if process:
        rec["processes"].add(process)
    if source:
        rec["sources"].add(source)


BEACON_PATH = re.compile(r"(?:^|[/_.\-?=&])(?:collect|track(?:ing)?|pixel|beacon|events?|log|analytics|metrics?|"
                         r"telemetry|ping|hit|stats?|impression|imp|click|rum|g/collect|j/collect|b/ss)(?:$|[/_.\-?=&])")


def read_ledger(path: Path, hosts: dict) -> int:
    """Hosts from the guard ledger copy: destinations, blocks, per-window domain counts and plain-HTTP requests."""
    # The published copy is immutable and contains every committed page. In
    # particular a leftover side file from an older run must never be consulted.
    uri = "file:" + urllib.parse.quote(str(path.resolve())) + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return _read_ledger(db, hosts)


def _read_ledger(db: sqlite3.Connection, hosts: dict) -> int:
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    n = 0

    def rec(h):
        h = norm_host(h)
        return hosts.setdefault(h, new_record(h)) if h else None

    if "destinations" in tables:
        for process, host, first_ts, last_ts, count in db.execute(
                "SELECT process, host, first_ts, last_ts, count FROM destinations"):
            r = rec(host)
            if r:
                _seen(r, first_ts, count, process, "ledger")
                _seen(r, last_ts)
                n += 1
    if "blocks" in tables:
        for day, process, host, count in db.execute("SELECT day, process, host, count FROM blocks"):
            r = rec(host)
            if r:
                try:
                    ts = time.mktime(time.strptime(day, "%Y-%m-%d")) + 43200
                except (TypeError, ValueError):
                    ts = None
                _seen(r, ts, count, process, "ledger")
                n += 1
    if {"domain_counts", "domain_windows"} <= tables:
        for host, started, count in db.execute(
                "SELECT c.host, w.started_at, sum(c.count) FROM domain_counts c JOIN domain_windows w ON w.id = c.window_id "
                "GROUP BY c.host, c.window_id"):
            r = rec(host)
            if r:
                _seen(r, started, count, None, "ledger")
                n += 1
    if "requests" in tables:
        for ts, process, method, host, path_, status, resp_bytes in db.execute(
                "SELECT ts, process, method, host, path, status, resp_bytes FROM requests WHERE method != 'CONNECT'"):
            r = rec(host)
            if not r:
                continue
            _seen(r, ts, 1, process, "ledger")
            http = r["http"]
            http["n"] += 1
            http["post"] += method == "POST"
            http["beacon_path"] += bool(BEACON_PATH.search((path_ or "").lower()))
            http["tiny"] += resp_bytes is not None and 0 <= resp_bytes < 100
            http["s204"] += status == 204
            n += 1
    # Legacy ledgers have no address columns. When a local collector records them, consume only numeric destination
    # evidence; never infer that a hostname is public from its suffix or from a new system/external DNS query.
    for table in ("destinations", "requests"):
        if table not in tables:
            continue
        columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
        for column in set(DESTINATION_IP_FIELDS) & columns:
            for host, value in db.execute(f"SELECT host, {column} FROM {table} WHERE {column} IS NOT NULL"):
                r = rec(host)
                if r is not None:
                    _address_evidence(r, value)
    return n


DNS_LINE = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\t(\S+)\t(\S+)\t")


def read_dns_log(paths: Iterable[Path], hosts: dict) -> int:
    """Names the DNS filter blocked (blocked-names.log and its rotated .gz copies)."""
    n = 0
    for path in paths:
        opener = gzip.open if str(path).endswith(".gz") else open
        try:
            handle = opener(path, "rt", errors="replace")
        except OSError:
            continue
        with handle:
            for line in handle:
                m = DNS_LINE.match(line)
                if not m:
                    continue
                h = norm_host(m.group(3))
                if not h:
                    continue
                ts = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
                _seen(hosts.setdefault(h, new_record(h)), ts, 1, None, "dns_log")
                n += 1
    return n


def dns_log_paths(log_dir: Path = DNS_LOG_DIR) -> list[Path]:
    try:
        return sorted(log_dir.glob("blocked-names*.log*"))
    except OSError:
        return []


def read_observations(db: sqlite3.Connection, hosts: dict) -> int:
    """Rows the layers write to the shared store: sites, actors and beacon-type counts per host."""
    n = 0
    for day, layer, actor, host, site, count, features in db.execute(
            "SELECT day, layer, actor, host, site, count, features FROM observations"):
        h = norm_host(host)
        if not h:
            continue
        r = hosts.setdefault(h, new_record(h))
        try:
            ts = time.mktime(time.strptime(day, "%Y-%m-%d")) + 43200
        except (TypeError, ValueError):
            ts = None
        _seen(r, ts, count, f"{layer}:{actor}" if layer == "proxy" else None, f"store:{layer}")
        if site:
            r["sites"].add(site)
        if layer == "browser" and actor:
            r["sites"].add(actor)
        try:
            feats = json.loads(features) if features else {}
        except ValueError:
            feats = {}
        if isinstance(feats, dict):
            for key in DESTINATION_IP_FIELDS:
                _address_evidence(r, feats.get(key))
        r["obs"]["requests"] += count or 0
        r["obs"]["beacon"] += _beaconish(feats)
        r["obs"]["third_party"] += float(feats.get("third_party", 0) or 0) if isinstance(feats, dict) else 0
        n += 1
    return n


def _beaconish(feats: dict) -> float:
    """Beacon-type requests in a layer's feature blob: ping/beacon resource types and the like."""
    total = 0.0
    if not isinstance(feats, dict):
        return 0.0
    for key, value in feats.items():
        if isinstance(value, dict):
            total += _beaconish(value) if key not in ("types", "type") else sum(
                float(v) for k, v in value.items() if isinstance(v, (int, float)) and k in ("ping", "beacon", "csp_report", "image_pixel"))
        elif isinstance(value, (int, float)) and not isinstance(value, bool) and "beacon" in key:
            total += float(value)
    return total


def persist_first_seen(side: sqlite3.Connection, hosts: dict) -> None:
    """Remember the earliest sighting of every host, so first-seen stays point-in-time after the ledger prunes."""
    with side:
        for h, r in hosts.items():
            if r.get("private_destination"):
                side.execute("INSERT OR IGNORE INTO private_destinations(host) VALUES(?)", (h,))
            if r["first_seen"] is None:
                continue
            side.execute("INSERT INTO hosts(host, first_seen, last_seen) VALUES(?,?,?) ON CONFLICT(host) DO UPDATE SET "
                         "first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)",
                         (h, r["first_seen"], r["last_seen"]))
    for h, first, last in side.execute("SELECT host, first_seen, last_seen FROM hosts"):
        r = hosts.setdefault(h, new_record(h))
        r["first_seen"] = first if r["first_seen"] is None else min(first, r["first_seen"])
        r["last_seen"] = last if r["last_seen"] is None else max(last, r["last_seen"])
    for (h,) in side.execute("SELECT host FROM private_destinations"):
        if h in hosts:
            hosts[h]["private_destination"] = True


def collect_hosts(ledger_copy: Path | None, dns_logs: Iterable[Path], db: sqlite3.Connection | None,
                  side: sqlite3.Connection | None = None) -> dict:
    hosts: dict = {}
    if ledger_copy and ledger_copy.exists():
        read_ledger(ledger_copy, hosts)
    read_dns_log(dns_logs, hosts)
    if db is not None:
        read_observations(db, hosts)
    if side is not None:
        persist_first_seen(side, hosts)
    return {h: r for h, r in hosts.items() if r["first_seen"] is not None}


# ---------------------------------------------------------------- what the lists say

def label_sources(db: sqlite3.Connection) -> dict[str, str]:
    """Label feeds that name trackers, ads, malware or phishing (benign and allow sets are not labels here)."""
    return {s: k for s, k in db.execute("SELECT source, kind FROM list_sources")
            if k in TRACKER_KINDS + MALWARE_KINDS}


def snapshot_file(snapshots: Path, source: str, suffix: str = ".txt.gz") -> Path:
    """A live feed's current snapshot file (store.snapshot_name: "hist:easylist" -> "hist_easylist")."""
    return snapshots / f"{store.snapshot_name(source)}{suffix}"


def history_membership(db: sqlite3.Connection, source: str, wanted: set[str], dates: Iterable[str],
                       labels=None) -> dict[str, set[str]]:
    """Which wanted names a feed listed on each date, read through learn/labels.py (live feeds: baseline plus change
    rows; hist: feeds: dated snapshot files). Dates before the feed's history began read as empty."""
    from learn import labels as labels_mod
    lab = labels or labels_mod.Labels(db)
    out = {}
    for d in sorted(set(dates)):
        out[d] = set(lab.membership(source, d) & wanted) if lab.known_at(source, d) else set()
    return out


class ListIndex:
    """Which label feeds list a host (any ancestor; exact for CNAME alias lists), for a fixed set of hosts. Streams
    each feed's snapshot once and keeps only the names asked about, so the 1.4M-name feeds never sit in memory."""

    def __init__(self, sources: dict[str, str], hosts: Iterable[str], snapshots: Path | None = None,
                 as_of: str | None = None, db: sqlite3.Connection | None = None):
        self.sources = sources
        self.hosts = set(hosts)
        wanted = {a for h in self.hosts for a in ancestors(h)} | self.hosts
        snapshots = Path(snapshots) if snapshots else store.learn_dir() / "snapshots"
        self._labels = None
        self.found: dict[str, set[str]] = {}
        for source in sources:
            names = self._names(source, snapshots, wanted, as_of, db)
            for name in names:
                self.found.setdefault(name, set()).add(source)

    @staticmethod
    def _stream(path: Path, wanted: set[str]) -> set[str]:
        if not path.exists():
            return set()
        with gzip.open(path, "rt") as handle:
            return {line.rstrip("\n") for line in handle if line.rstrip("\n") in wanted}

    def _names(self, source: str, snapshots: Path, wanted: set[str], as_of: str | None, db) -> set[str]:
        if as_of is None and not source.startswith("hist:"):
            return self._stream(snapshot_file(snapshots, source), wanted)
        # A past date, or a backfilled hist: feed (kept as dated files): read through learn/labels.py.
        from learn import labels as labels_mod
        if self._labels is None:
            self._labels = labels_mod.Labels(db)
        date = as_of or (self._labels.snapshot_dates(source) or [None])[-1]
        if not date:
            return set()
        return history_membership(db, source, wanted, [date], self._labels)[date]

    def listed_by(self, host: str) -> set[str]:
        out = set(self.found.get(host, ()))
        for a in ancestors(host)[1:]:
            out |= {s for s in self.found.get(a, ()) if s not in EXACT_SOURCES}
        return out

    def heads(self, host: str) -> dict:
        by = self.listed_by(host)
        return {"tracker": int(any(self.sources[s] in TRACKER_KINDS for s in by)),
                "malware": int(any(self.sources[s] in MALWARE_KINDS for s in by)),
                "sources": sorted(by)}


class CompiledList:
    """The DNS filter's own compiled list (dnscrypt-proxy syntax: suffix names, "=exact", "prefix.*")."""

    def __init__(self, path: Path, hosts: Iterable[str]):
        wanted = {a for h in hosts for a in ancestors(h)} | set(hosts)
        firsts = {h.split(".")[0] for h in hosts}
        self.suffix: set[str] = set()
        self.exact: set[str] = set()
        self.prefix: set[str] = set()
        self.loaded = False
        try:
            handle = open(path, errors="replace")
        except OSError:
            return
        with handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.endswith(".*"):
                    if line[:-2] in firsts:
                        self.prefix.add(line[:-2])
                elif line.startswith("="):
                    if line[1:] in wanted:
                        self.exact.add(line[1:])
                elif line in wanted:
                    self.suffix.add(line)
        self.loaded = True

    def match(self, host: str) -> bool:
        return (host in self.exact or any(a in self.suffix for a in ancestors(host) + [host])
                or host.split(".")[0] in self.prefix)


# ---------------------------------------------------------------- reference downloads (kept as dated local copies)

def fetch(url: str, dest: Path, max_age: float, now: float | None = None, timeout: float = 120,
          opener=urllib.request.urlopen) -> tuple[Path | None, bool]:
    """Download url to dest unless the local copy is younger than max_age; conditional on ETag. Returns
    (path or None, changed). A failed download keeps the last good copy."""
    now = now or time.time()
    meta_path = dest.with_name(dest.name + ".meta.json")
    try:
        meta = json.loads(meta_path.read_text())
    except (OSError, ValueError):
        meta = {}
    if dest.exists() and now - meta.get("checked", 0) < max_age:
        return dest, False
    headers = {"User-Agent": USER_AGENT}
    if dest.exists() and meta.get("etag"):
        headers["If-None-Match"] = meta["etag"]
    try:
        with opener(urllib.request.Request(url, headers=headers), timeout=timeout) as resp:
            body = resp.read()
            etag = resp.headers.get("ETag")
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            meta["checked"] = now
            meta_path.write_text(json.dumps(meta))
            return dest, False
        return (dest if dest.exists() else None), False
    except (urllib.error.URLError, OSError, TimeoutError):
        return (dest if dest.exists() else None), False
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_bytes(body)
    os.replace(tmp, dest)
    meta_path.write_text(json.dumps({"url": url, "checked": now, "etag": etag, "bytes": len(body)}))
    return dest, True


def _domains(text: str) -> set[str]:
    return {ln.strip().lower() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")}


def list_date(text: str, default: float) -> float:
    """The "Last modified: 01 Dec 2026 06:59 UTC" header of a HaGeZi list, as epoch seconds (midnight UTC)."""
    m = re.search(r"^# Last modified: (\d{1,2} \w{3} \d{4})", text[:2000], re.M)
    if not m:
        return default
    try:
        return float(calendar.timegm(time.strptime(m.group(1), "%d %b %Y")))
    except ValueError:
        return default


def _gz_write(path: Path, header: list[str], lines: Iterable[str]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with gzip.open(tmp, "wt", compresslevel=6) as out:
        for h in header:
            out.write(f"# {h}\n")
        for line in lines:
            out.write(line + "\n")
    os.replace(tmp, path)


def refresh_nrd(now: float | None = None, fetcher=fetch) -> dict:
    """Daily NRD snapshot: the domains that entered HaGeZi's 7-day NRD list since the last snapshot, with their
    registration window, as nrd/<date>.txt.gz (DGA-flagged names marked). The first run seeds from all five windows
    (up to 35 days back). Snapshots older than NRD_KEEP_DAYS are removed; per-domain estimates for hosts this Mac
    sees are kept for good in the side database (reg_estimate)."""
    now = now or time.time()
    base = domain_dir() / "nrd"
    raw = base / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    state_path = base / "state.json"
    try:
        state = json.loads(state_path.read_text())
    except (OSError, ValueError):
        state = {}
    if state.get("last") == today:
        return {"date": today, "skipped": True}
    dga_path, _ = fetcher(NRD_BASE + DGA_FILE + ".txt", raw / f"{DGA_FILE}.txt", 20 * 3600, now)
    dga = _domains(dga_path.read_text(errors="ignore")) if dga_path else set()
    seed = not state.get("last")
    written = {}
    for name, lo, hi in (NRD_WINDOWS if seed else NRD_WINDOWS[:1]):
        path, _ = fetcher(NRD_BASE + name + ".txt", raw / f"{name}.txt", 20 * 3600, now)
        if not path:
            continue
        text = path.read_text(errors="ignore")
        current = _domains(text)
        listed = list_date(text, now)  # the windows count back from the list's own date, not from today
        reg_lo = time.strftime("%Y-%m-%d", time.gmtime(listed - hi * DAY))
        reg_hi = time.strftime("%Y-%m-%d", time.gmtime(listed - lo * DAY))
        if name == "nrd7":
            last_file = base / "nrd7.last.txt.gz"
            previous = set(gzip.decompress(last_file.read_bytes()).decode().split("\n")) - {""} if last_file.exists() else set()
            entered = current - previous
            if not seed:
                reg_lo = state.get("last_reg_hi", reg_lo)  # registered after the window the last snapshot covered
            _gz_write(last_file, [], sorted(current))
        else:
            entered = current
        out = base / (f"{today}.txt.gz" if name == "nrd7" else f"{today}.{name}.txt.gz")
        _gz_write(out, [f"source {NRD_BASE}{name}.txt (HaGeZi NRD, GPL-3.0)", f"reg_lo={reg_lo} reg_hi={reg_hi}"],
                  (d + "\tdga" if d in dga else d for d in sorted(entered)))
        written[name] = len(entered)
        if name == "nrd7":
            state["last_reg_hi"] = reg_hi
        # Raw lists are big (~40 MB each) and only needed for the next diff, which nrd7.last covers.
        if name != "nrd7":
            path.unlink(missing_ok=True)
    state["last"] = today
    state_path.write_text(json.dumps(state))
    cutoff = now - NRD_KEEP_DAYS * DAY
    for f in base.glob("20??-??-??*.txt.gz"):
        try:
            if time.mktime(time.strptime(f.name[:10], "%Y-%m-%d")) < cutoff:
                f.unlink()
        except ValueError:
            pass
    return {"date": today, "seed": seed, "written": written}


def nrd_snapshots() -> list[Path]:
    return sorted((domain_dir() / "nrd").glob("20??-??-??*.txt.gz"))


def match_registration(side: sqlite3.Connection, registrables: Iterable[str], snapshots: Iterable[Path] | None = None) -> int:
    """Record the registration window of every registrable domain this Mac has seen that an NRD snapshot lists.
    The earliest window wins (a domain re-entering NRD later is a re-registration, still recorded as first)."""
    wanted = set(registrables) - {r[0] for r in side.execute("SELECT registrable FROM reg_estimate")}
    if not wanted:
        return 0
    found: dict[str, tuple[str, str, int]] = {}
    for path in (snapshots if snapshots is not None else nrd_snapshots()):
        lo = hi = None
        with gzip.open(path, "rt") as handle:
            for line in handle:
                if line.startswith("#"):
                    m = re.search(r"reg_lo=(\S+) reg_hi=(\S+)", line)
                    if m:
                        lo, hi = m.group(1), m.group(2)
                    continue
                name, _, flag = line.rstrip("\n").partition("\t")
                if name in wanted and lo and (name not in found or lo < found[name][0]):
                    found[name] = (lo, hi, int(flag == "dga"))
    today = time.strftime("%Y-%m-%d")
    with side:
        side.executemany("INSERT OR IGNORE INTO reg_estimate(registrable, reg_lo, reg_hi, dga, matched) VALUES(?,?,?,?,?)",
                         [(k, v[0], v[1], v[2], today) for k, v in found.items()])
    return len(found)


def nrd_coverage_start() -> str | None:
    """Earliest registration date the kept NRD snapshots can speak for (before it, 'not NRD' means unknown)."""
    starts = []
    for path in nrd_snapshots():
        with gzip.open(path, "rt") as handle:
            for _ in range(3):
                m = re.search(r"reg_lo=(\S+)", handle.readline())
                if m:
                    starts.append(m.group(1))
                    break
    return min(starts) if starts else None


def refresh_tranco(now: float | None = None, fetcher=fetch) -> Path | None:
    path, _ = fetcher(TRANCO_URL, domain_dir() / "tranco-top-1m.csv.zip", 7 * DAY, now)
    return path


def load_tranco(path: Path | None, limit: int = 1_000_000) -> dict[str, int]:
    """registrable domain -> rank (Tranco top 1M; list license: see docs, used locally as a popularity prior only)."""
    if not path or not path.exists():
        return {}
    ranks: dict[str, int] = {}
    with zipfile.ZipFile(path) as zf:
        name = zf.namelist()[0]
        with zf.open(name) as raw:
            for line in io.TextIOWrapper(raw, encoding="utf-8", errors="ignore"):
                rank, _, domain = line.strip().partition(",")
                if rank.isdigit() and int(rank) <= limit:
                    ranks.setdefault(domain.lower(), int(rank))
    return ranks


def refresh_ip2asn(now: float | None = None, fetcher=fetch) -> Path | None:
    path, _ = fetcher(IP2ASN_URL, domain_dir() / "ip2asn-combined.tsv.gz", 7 * DAY, now)
    return path


def sample_listed(sources: dict[str, str], kinds: tuple, n: int, *, seed: int = 0, exclude: Iterable[str] = (),
                  prefer: Iterable[Path] = (), snapshots: Path | None = None) -> list[str]:
    """Up to n names that the given kinds of label feeds list, for heads with few positives among this Mac's hosts.
    Half come from names that are also newly registered (prefer: NRD snapshot files), as those are alive and look
    like what a new candidate looks like; the rest are uniform. Deterministic for a seed."""
    import random
    snapshots = Path(snapshots) if snapshots else store.learn_dir() / "snapshots"
    exclude = set(exclude)
    listed: set[str] = set()
    for source, kind in sources.items():
        if kind in kinds and (snapshots / f"{source}.txt.gz").exists():
            with gzip.open(snapshots / f"{source}.txt.gz", "rt") as handle:
                listed.update(line.rstrip("\n") for line in handle)
    listed -= exclude
    listed = {h for h in listed if norm_host(h)}
    recent: set[str] = set()
    for path in prefer:
        with gzip.open(path, "rt") as handle:
            recent.update(name for name in (ln.split("\t")[0].rstrip("\n") for ln in handle if not ln.startswith("#"))
                          if name in listed)
    rng = random.Random(seed)
    first = sorted(recent)
    rng.shuffle(first)
    picked = first[: n // 2]
    rest = sorted(listed - set(picked))
    rng.shuffle(rest)
    picked += rest[: n - len(picked)]
    return sorted(picked)
