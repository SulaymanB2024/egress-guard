"""Bounded local summaries of guard timings and recorded domain decisions."""

import bisect
from contextlib import closing
import heapq
import json
import math
from pathlib import Path
import sqlite3
import threading
import time

from domain_rollups import MAX_DETAIL_ROWS, MAX_KEYS_PER_WINDOW

HOURS = (1, 24, 168)
WINDOW_LIMIT = 10_080
OWNER_LIMIT = 64
ROW_LIMIT = 420
DOMAIN_LIMIT = 20
OVERVIEW_LIMIT = 5
QUERY_SECONDS = .6
REVIEW_WALL_SECONDS = 2.4


def nonnegative(value):
    return value if type(value) is int and value >= 0 else 0


def moment(value):
    return value if type(value) in (float, int) and math.isfinite(value) and value > 0 else None


def histogram(value):
    """Return sampled upper quantiles; never reinterpret a bucket as an average."""
    if not isinstance(value, dict):
        return {"samples": 0, "p50_upper_ns": None, "p95_upper_ns": None, "max_ns": None}
    bounds, counts = value.get("upper_bounds"), value.get("counts")
    if (not isinstance(bounds, list) or not isinstance(counts, list) or len(bounds) > 32
            or len(counts) != len(bounds) + 1
            or any(type(item) is not int or item < 0 for item in [*bounds, *counts])
            or any(a >= b for a, b in zip(bounds, bounds[1:]))):
        return histogram(None)
    samples = sum(counts)
    maximum = value.get("max")
    maximum = maximum if type(maximum) is int and maximum >= 0 and samples else None

    def quantile(fraction):
        if not samples:
            return None
        target, cumulative = math.ceil(samples * fraction), 0
        for index, number in enumerate(counts):
            cumulative += number
            if cumulative >= target:
                return bounds[index] if index < len(bounds) else maximum
        return None

    return {"samples": samples, "p50_upper_ns": quantile(.5),
            "p95_upper_ns": quantile(.95), "max_ns": maximum}


def _destination_rank(row):
    """Review passed decisions first, then break ties by overall volume and name."""
    return -row["allowed"], -row["matched"], row["host"]


def _visible_owners(owners):
    """Keep high-volume groups and the largest passed destinations within one detail budget."""
    # Preserve the previous 20 busiest groups even when many small groups have passes.
    busiest = heapq.nsmallest(20, owners.values(), key=lambda row: (-row["matched"], row["owner"]))
    leaders = heapq.nsmallest(
        OVERVIEW_LIMIT,
        ((_destination_rank(domain), owner["owner"]) for owner in owners.values()
         for domain in owner["domains"] if domain["allowed"]),
    )
    pinned = {row["owner"] for row in busiest} | {name for _, name in leaders}

    def rank(owner):
        passed = sum(domain["allowed"] for domain in owner["domains"])
        return -passed, -owner["matched"], owner["owner"]

    visible = heapq.nsmallest(OWNER_LIMIT, owners.values(), key=lambda row: (row["owner"] not in pinned, rank(row)))
    visible.sort(key=rank)
    # Reserve a row for every shown group and its best domain. Keep the combined
    # number of rows at or below the previous maximum (20 groups + 400 domains).
    room = ROW_LIMIT - 2 * len(visible)
    extras = [(domain, row) for row in visible for domain in row["domains"][1:]]
    if len(extras) > room:
        for row in visible:
            del row["domains"][1:]
        for domain, row in heapq.nsmallest(room, extras, key=lambda pair: _destination_rank(pair[0])):
            row["domains"].append(domain)
    return visible


def _review_deadline(wall=time.monotonic, cpu=getattr(time, "thread_time", time.process_time)):
    """Keep the query work bound while allowing brief scheduling delays on a busy Mac."""
    wall_stop = wall() + REVIEW_WALL_SECONDS
    work_stop = cpu() + QUERY_SECONDS

    def expired():
        return int(wall() >= wall_stop or cpu() >= work_stop)

    return expired


def _recorded(db, now, hours):
    """Read one consistent snapshot and reconcile each window before counting it."""
    db.execute("BEGIN")
    where = "w.started_at >= ? AND w.ended_at <= ?"
    params = now - hours * 3600, now
    # Older ledgers lack the declared detail count. Reconcile it wherever the writer supplies it.
    declared = any(row[1] == "detail_rows" for row in db.execute("PRAGMA table_info(domain_windows)"))
    detail = "detail_rows" if declared else "NULL"
    windows = db.execute(
        f"SELECT started_at,ended_at,recorded,overflow,id,{detail} FROM domain_windows w WHERE " + where +
        " ORDER BY started_at,w.id LIMIT ?", (*params, WINDOW_LIMIT + 1)).fetchall()
    if not windows:
        return [], {}
    if len(windows) > WINDOW_LIMIT or any(
        not (moment(start) and moment(end) and start < end
             and type(recorded) is int and recorded >= 0 and type(overflow) is int and overflow >= 0
             and (not declared or (type(size) is int and 0 <= size <= MAX_KEYS_PER_WINDOW)))
        for start, end, recorded, overflow, _, size in windows
    ):
        raise ValueError("Invalid recording windows")

    # The recording limit bounds the scan before any grouping. Corrupt or
    # incomplete windows must not be reported as a successful, smaller sample.
    remaining = {key: [recorded, size if declared else MAX_KEYS_PER_WINDOW]
                 for _, _, recorded, _, key, size in windows}
    buckets = {}
    rows = db.execute(
        "SELECT c.window_id,c.host,c.event,c.decision,c.count "
        "FROM domain_counts c JOIN domain_windows w ON w.id=c.window_id WHERE " + where +
        " LIMIT ?", (*params, MAX_DETAIL_ROWS + 1))
    for number, (key, host, event, decision, count) in enumerate(rows, 1):
        if (number > MAX_DETAIL_ROWS or not isinstance(host, str) or not 0 < len(host) <= 253
                or type(count) is not int or count <= 0 or event not in ("tls_handshake", "http_request")
                or decision not in ("blocked", "passed")):
            raise ValueError("Invalid recorded decision")
        window = remaining[key]
        window[0] -= count
        window[1] -= 1
        counts = buckets.setdefault(host, [0, 0, 0])
        counts[0] += count
        if decision == "blocked":
            counts[1] += count
        if event == "tls_handshake":
            counts[2] += count
    if any(balance or slots < 0 or (declared and slots) for balance, slots in remaining.values()):
        raise ValueError("Decision counts disagree with the recording windows")
    return windows, buckets


def _window_coverage(windows, hours):
    """Measure the union of retained intervals, including neither gaps nor duplicate time."""
    end = windows[0][0]
    gaps = 0
    lengths, overlaps = [], []
    for start, stop, *_ in windows:
        if start > end + 5:
            gaps += 1
        lengths.append(max(0, stop - max(start, end)))
        overlaps.append(max(0, min(stop, end) - start))
        end = max(end, stop)
    requested = hours * 3600
    recorded = min(requested, round(math.fsum(lengths), 3))
    return {"requested_seconds": requested, "recorded_seconds": recorded,
            "missing_seconds": round(requested - recorded, 3),
            "overlap_seconds": round(math.fsum(overlaps), 3), "gaps": gaps,
            "window_status": "full" if recorded == requested else "partial"}


def _unavailable(report, reason):
    """Do not turn an unmeasurable period into a successful zero-match report."""
    report.update(available=False, state="unavailable", reason=reason, totals=dict.fromkeys(report["totals"]))
    return report


class HealthCache:
    """Cache readings from a caller-provided, authenticated reader."""

    def __init__(self, reader, ports, ttl=5, clock=time.monotonic):
        self.reader, self.ttl, self.clock = reader, ttl, clock
        self.cells = {}
        self.locks = {port: threading.Lock() for port in ports}

    def read(self, port):
        if port not in self.locks:
            return {"ready": False}
        with self.locks[port]:
            cached = self.cells.get(port)
            if cached and self.clock() - cached[0] < self.ttl:
                return cached[1]
            value = self.reader(port)
            self.cells[port] = self.clock(), value
            return value


class Insights:
    def __init__(self, state, host_filter, health_reader, attribution=None, clock=time.time):
        self.state, self.host_filter = Path(state), host_filter
        self.health_reader, self.clock = health_reader, clock
        self.attribution = attribution
        self.cache = {}
        # An attribution scan must not hold up an independent performance read.
        self.summary_lock = threading.Lock()
        self.performance_lock = threading.Lock()

    def lookup(self, host):
        attribution = self.attribution
        if attribution:
            return attribution.lookup(host)
        return {"owner": None, "matched_domain": None, "classification": "unknown",
                "categories": [], "match": None, "evidence": None,
                "reason": "Owner metadata is not available."}

    def _cached(self, key, loader, seconds):
        with self.performance_lock if key == "performance" else self.summary_lock:
            now = self.clock()
            cached = self.cache.get(key)
            if cached and 0 <= now - cached[0] < seconds:
                return cached[1]
            started = time.monotonic()
            result = loader(now)
            result["summary_time_ms"] = round((time.monotonic() - started) * 1000, 3)
            self.cache[key] = now, result
            return result

    def _database(self, *, review=False):
        db = sqlite3.connect((self.state / "ledger.sqlite3").resolve().as_uri() + "?mode=ro",
                             uri=True, timeout=.2)
        deadline = time.monotonic() + QUERY_SECONDS
        db.execute("PRAGMA query_only=ON")
        expired = _review_deadline() if review else lambda: int(time.monotonic() >= deadline)
        db.set_progress_handler(expired, 2500)
        return db

    def intelligence(self, hours=24):
        if type(hours) is not int or hours not in HOURS:
            raise ValueError("Choose the last hour, day, or seven days.")
        return self._cached(("intelligence", hours), lambda now: self._intelligence(now, hours), 15)

    def _intelligence(self, now, hours):
        attribution = self.attribution
        source = attribution.source() if attribution else None
        lookup = self.lookup
        report = {
            "available": False, "state": "collecting", "checked_at": now,
            "window": {"from": None, "to": None, "kind": "recorded_windows", "requested_hours": hours},
            "units": "Guard-visible TLS handshake decisions and plaintext HTTP requests",
            "totals": dict.fromkeys(("events", "matched", "blocked", "allowed", "observed", "unmatched", "owner_known", "other"), 0),
            "owners": [], "unattributed": [], "sources": [source] if source else [],
            "coverage": {"events_recorded": 0, "events_analyzed": 0, "domains_recorded": 0,
                         "domains_analyzed": 0, "overflow_events": 0, "truncated": False,
                         "gaps": 0, "hidden_domains": 0, "owners_total": 0, "owners_shown": 0},
            "origin_app": "unknown", "origin_site": "unknown",
        }
        try:
            with closing(self._database(review=True)) as db:
                if not db.execute("SELECT 1 FROM sqlite_master WHERE name='domain_windows'").fetchone():
                    return report
                windows, rows = _recorded(db, now, hours)
        except (sqlite3.Error, ValueError, TypeError, OverflowError):
            return _unavailable(report, "recording_unavailable")
        if not windows:
            return report

        coverage = report["coverage"]
        coverage.update(events_recorded=sum(row[2] for row in windows),
                        overflow_events=sum(row[3] for row in windows),
                        domains_recorded=len(rows), hidden_events=0, windows=len(windows))
        coverage.update(_window_coverage(windows, hours))
        report["window"].update({"from": windows[0][0], "to": max(row[1] for row in windows)})
        if not source or source.get("state") not in (None, "fresh", "stale"):
            return _unavailable(report, "attribution_unavailable")
        report.update(available=True, state="available")
        owners = {}
        totals = report["totals"]
        for host, (events, blocked, tls) in sorted(rows.items(), key=lambda pair: (-pair[1][0], pair[0])):
            passed, http = events - blocked, events - tls
            host = self.host_filter(host)
            if not host:
                coverage["hidden_domains"] += 1
                coverage["hidden_events"] += events
                continue
            coverage["domains_analyzed"] += 1
            coverage["events_analyzed"] += events
            totals["events"] += events
            detail = lookup(host)
            owner = detail.get("owner")
            listed = detail.get("classification") == "listed_tracker"
            if owner:
                totals["owner_known"] += events
            else:
                totals["unmatched"] += events
                if len(report["unattributed"]) < 12 and detail.get("reason") != "invalid_or_private_host":
                    report["unattributed"].append({"host": host, "events": events, "blocked": blocked, "allowed": passed})
            if not listed or not owner:
                totals["other"] += events
                continue
            totals["matched"] += events
            totals["blocked"] += blocked
            totals["allowed"] += passed
            if owner not in owners:
                owners[owner] = {"owner": owner, "matched": 0, "blocked": 0, "allowed": 0,
                                 "observed": 0, "domains": [], "domains_count": 0}
            row = owners[owner]
            row["matched"] += events
            row["blocked"] += blocked
            row["allowed"] += passed
            row["domains_count"] += 1
            # Every visible decision counts above. Bound only the detail records retained for display.
            domains = row["domains"]
            if len(domains) == DOMAIN_LIMIT and (-passed, -events, host) >= _destination_rank(domains[-1]):
                continue
            domain = {"host": host, "matched": events, "blocked": blocked, "allowed": passed,
                      "observed": 0, "categories": detail.get("categories", []),
                      "matched_domain": detail.get("matched_domain"), "evidence": detail.get("evidence"),
                      "reason": detail.get("reason", ""), "tls_handshakes": tls, "http_requests": http}
            bisect.insort(domains, domain, key=_destination_rank)
            if len(domains) > DOMAIN_LIMIT:
                domains.pop()

        if not coverage["events_analyzed"] and (coverage["events_recorded"] or coverage["overflow_events"]):
            return _unavailable(report, "no_eligible_decisions")
        report["owners"] = visible = _visible_owners(owners)
        coverage.update(owners_total=len(owners), owners_shown=len(visible),
                        tracker_domains_total=sum(row["domains_count"] for row in owners.values()),
                        tracker_domains_shown=sum(len(row["domains"]) for row in visible),
                        blocked_shown=sum(d["blocked"] for row in visible for d in row["domains"]),
                        allowed_shown=sum(d["allowed"] for row in visible for d in row["domains"]))
        coverage["truncated"] = coverage["tracker_domains_total"] > coverage["tracker_domains_shown"]
        return report

    def performance(self):
        return self._cached("performance", self._performance, 5)

    def _performance(self, now):
        health = self.health_reader()
        # A verified 503 can still explain why the guard is not ready.
        current = health.get("performance")
        report = {"state": "collecting", "checked_at": now, "started_at": None,
                  "window": {"from": now - 3600, "to": now}, "connections": {}, "timing": [],
                  "ledger": {}, "resources": {}, "points": [], "timing_period": None,
                  "proxy_ready": health.get("ready") is True,
                  "collection": {"snapshot_interval_s": 60, "retention_days": 7, "sample_every": 16}}
        if not isinstance(current, dict) or current.get("version") != 1 or not moment(current.get("started_at_unix_s")):
            report["state"] = "collecting" if health.get("ready") else "unavailable"
            return report
        started = current["started_at_unix_s"]
        report.update(state="available", started_at=started, pid=current.get("pid"),
                      timing_period={"from": started, "to": now, "kind": "since_restart"})
        resources = current.get("resources", {})
        report["resources"] = {key: value for key, value in resources.items()
                               if key in {"cpu_user_s", "cpu_system_s", "peak_rss_bytes", "host_load_1m", "host_load_5m", "logical_cpus"}
                               and type(value) in (int, float) and math.isfinite(value) and value >= 0}
        connections = current.get("connections", {})
        report["connections"] = {
            "connect_requests": nonnegative(connections.get("proxy_connect_requests")),
            "upstream_attempts": nonnegative(connections.get("upstream_connect_attempts")),
            "client_opened": nonnegative(connections.get("client_opened")),
            "client_closed": nonnegative(connections.get("client_closed")),
        }
        ledger = current.get("ledger", {})
        report["ledger"] = {key: nonnegative(ledger.get(key)) for key in (
            "queue_depth", "queue_capacity", "outstanding_writes", "committed_writes", "dropped_writes",
            "storage_failures", "retry_attempts", "committed_batches", "history_write_failures", "domain_windows_dropped")}
        domain = current.get("domain_filter", {})
        report["collection"]["sample_every"] = nonnegative(domain.get("sample_every"))
        for name, values in domain.get("by_hook", {}).items():
            report["timing"].append({"label": name.replace("_", " "), "sampled": True,
                                     **histogram(values.get("elapsed_ns"))})
        for name, value in (("policy reload", current.get("policy_reload", {}).get("elapsed_ns")),
                            ("ledger transaction", ledger.get("transaction_elapsed_ns")),
                            ("ledger batch to commit", ledger.get("batch_elapsed_ns"))):
            report["timing"].append({"label": name, "sampled": False, **histogram(value)})
        try:
            with closing(self._database()) as db:
                history = db.execute(
                    "SELECT captured_at,snapshot FROM performance_samples "
                    "WHERE captured_at >= ? AND captured_at <= ? AND length(snapshot)<=8192 "
                    "ORDER BY captured_at LIMIT 10080", (now - 3600, now)).fetchall()
        except sqlite3.Error:
            return report
        previous = None
        for at, raw in history:
            try:
                sample = json.loads(raw)
                identity = sample["pid"], sample["started_at_unix_s"]
                count = sample["connections"]["proxy_connect_requests"]
                if not moment(at) or type(count) is not int or count < 0:
                    continue
            except (ValueError, TypeError, KeyError):
                continue
            point = {"at": at, "from": None, "interval_s": None, "proxy_connect_per_minute": None, "break_before": True}
            if previous:
                prior_at, prior_identity, prior_count = previous
                elapsed = at - prior_at
                if identity == prior_identity and 0 < elapsed <= 150 and count >= prior_count:
                    point.update({"from": prior_at, "interval_s": elapsed,
                                  "proxy_connect_per_minute": (count - prior_count) * 60 / elapsed,
                                  "break_before": False})
            report["points"].append(point)
            previous = at, identity, count
        return report
