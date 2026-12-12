"""A bounded, read-only projection of one destination's recorded proxy decisions.

Policy is deliberately outside this module: historical evidence must not be
reclassified when the operator changes a rule. No request paths or bodies leave it.
"""
from collections import OrderedDict
from contextlib import closing
import math
from pathlib import Path
import sqlite3
import threading
import time


def _moment(value):
    return value if type(value) in (int, float) and math.isfinite(value) and value > 0 else None


def _name(value):
    if not isinstance(value, str):
        return "Unknown app"
    if value == "system proxy":
        return "System proxy · app unknown"
    return " ".join(value.rsplit("/", 1)[-1].split())[:80] or "Unknown app"


class ConnectionObservations:
    def __init__(self, state, *, clock=time.time):
        self.path = Path(state) / "ledger.sqlite3"
        self.clock = clock
        self.lock = threading.Lock()
        self.cache = OrderedDict()

    def read(self, host):
        now = self.clock()
        with self.lock:
            cell = self.cache.get(host)
            if cell and 0 <= now - cell[0] < 5:
                self.cache.move_to_end(host)
                return cell[1]
            result = self._read(host, now)
            self.cache[host] = now, result
            self.cache.move_to_end(host)
            while len(self.cache) > 128:
                self.cache.popitem(last=False)
            return result

    def _read(self, host, now):
        since = now - 24 * 3600
        result = {"available": False, "window_hours": 24, "from": since, "to": now,
                  "first_seen": None, "last_seen": None, "passed": None,
                  "blocked": None, "observed": None, "processes": [], "partial": True,
                  "timestamp_precision": "recorded window", "state": "unavailable",
                  "detail": "Recorded decisions could not be read."}
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=.2)) as db:
                deadline = time.monotonic() + .6
                db.execute("PRAGMA query_only=ON")
                db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 2000)
                # Retention can prune windows between SELECTs. Keep coverage and totals
                # on the same read snapshot until this connection closes.
                db.execute("BEGIN")
                tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                processes = []
                if "destinations" in tables:
                    processes = db.execute(
                        "SELECT process,last_ts FROM destinations WHERE host=? AND last_ts BETWEEN ? AND ? "
                        "ORDER BY last_ts DESC LIMIT 16", (host, since, now)).fetchall()
                windows = []
                if {"domain_windows", "domain_counts"} <= tables:
                    # Validate before filtering on end time. SQLite would silently
                    # exclude a malformed end and make missing counts look like zero.
                    candidates = db.execute(
                        "SELECT id,started_at,ended_at,overflow FROM domain_windows "
                        "WHERE started_at>=? OR started_at IS NULL ORDER BY started_at LIMIT 10081", (since,))
                    for index, window in enumerate(candidates):
                        _, start, end, _ = window
                        if index >= 10080 or not _moment(start) or not _moment(end) or start >= end:
                            return result
                        if end <= now:
                            windows.append(window)
                rows = []
                if windows:
                    rows = db.execute(
                        "SELECT c.decision,SUM(c.count),MIN(w.started_at),MAX(w.ended_at), "
                        "MAX(typeof(c.count) != 'integer' OR c.count < 0) AS invalid_count "
                        "FROM domain_counts c JOIN domain_windows w ON c.window_id=w.id "
                        "WHERE c.host=? AND w.started_at>=? AND w.ended_at<=? "
                        "AND c.decision IN ('passed','blocked') GROUP BY c.decision", (host, since, now)).fetchall()
        except sqlite3.Error:
            return result
        # SUM skips NULLs and can hide a negative count behind a positive one.
        if any(row[4] for row in rows):
            return result
        result.update(state="collecting", detail="No completed proxy window contains this destination yet.")
        if windows:
            counts = {row[0]: row[1] for row in rows}
            first = min((row[2] for row in rows), default=None)
            last = max((row[3] for row in rows), default=None)
            partial = (windows[0][1] > since + 120 or windows[-1][2] < now - 120
                       or any(row[3] for row in windows)
                       or any(later[1] > earlier[2] + 5 for earlier, later in zip(windows, windows[1:])))
            result.update(available=True, state="available", passed=counts.get("passed", 0),
                          blocked=counts.get("blocked", 0), first_seen=first, last_seen=last,
                          partial=partial, detail="Completed system-proxy windows; gaps and overflow remain visible.")
            if rows:
                result["processes"].append({"name": "System proxy · app unknown",
                                            "passed": result["passed"], "blocked": result["blocked"]})
        # Destination counters span their entire retained lifetime. They supply
        # app/last-contact evidence, never invented last-24-hour pass counts.
        names = {row["name"] for row in result["processes"]}
        for process, last in processes:
            name = _name(process)
            if name not in names:
                result["processes"].append({"name": name, "passed": None, "blocked": None})
                names.add(name)
            if not result["available"] and _moment(last):
                result.update(available=True, state="observed", last_seen=last,
                              detail="Destination observed; this record does not establish whether traffic passed.",
                              timestamp_precision="last observation")
        return result
