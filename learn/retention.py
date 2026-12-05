"""Thirty-day expiry for the existing local learning store (nightly, not on the request path).

Public list history and numeric daily metrics do not contain browsing events.
The promotion/demotion ledger is policy state: in particular, dropping an old
demotion can re-admit a host the owner previously rejected. Keep that authority
intact. Predictions, observations and feedback are evidence, not authority.

A pre-existing installation must first have an empty expired set. An upgrade
must never interpret old data as consent to delete it. Once armed, subsequent
nightly expiry is automatic. Only counts and dates leave this module.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime
import json
import sqlite3
import time

from learn import store
from learn.health import UNAVAILABLE, PARTIAL
from learn.path_privacy import normalize_feature_paths

RETENTION_DAYS = 30
# Names/columns are fixed, never interpolated from database contents or input.
EVIDENCE = {"observations": ("day", True), "predictions": ("created", False), "feedback": ("ts", False)}
AUDIT = {**EVIDENCE, "promotions": ("ts", False), "metrics": ("day", True)}


def audit(db: sqlite3.Connection, now: float) -> dict:
    """Read-only aggregate preflight; granularity matches the DNS telemetry expiry."""
    cutoff = now - RETENTION_DAYS * 86400
    day = datetime.fromtimestamp(cutoff).date().isoformat()
    tables = {}
    for table, (field, daily) in AUDIT.items():
        date_field = field if daily else f"date({field}, 'unixepoch', 'localtime')"
        count, oldest, latest, expired = db.execute(
            f"SELECT count(*), min({date_field}), max({date_field}), coalesce(sum({field} < ?),0) FROM {table}",
            (day if daily else cutoff,)).fetchone()
        tables[table] = {"count": count, "oldest": oldest, "latest": latest, "expired": expired}
    return {"cutoff_day": day, "tables": tables}


def expire(db: sqlite3.Connection, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    # Secure deletion covers pages modified before the subsequent full vacuum.
    db.execute("PRAGMA secure_delete=ON")
    with db:
        db.execute("BEGIN IMMEDIATE")
        report = audit(db, now)
        old = sum(report["tables"][table]["expired"] for table in EVIDENCE)
        db.execute("CREATE TABLE IF NOT EXISTS retention_v1 (id INTEGER PRIMARY KEY CHECK(id=1), "
                   "activated_at REAL NOT NULL, vacuum_pending INTEGER NOT NULL)")
        state = db.execute("SELECT vacuum_pending FROM retention_v1 WHERE id=1").fetchone()
        if state is None and old:
            return {"status": "unavailable", "reason": "preexisting_expired_rows_need_owner_approval", **report}
        if state is None:
            db.execute("INSERT INTO retention_v1 VALUES(1,?,0)", (now,))

        deleted = {}
        for table, (field, daily) in EVIDENCE.items():
            bound = report["cutoff_day"] if daily else now - RETENTION_DAYS * 86400
            deleted[table] = db.execute(f"DELETE FROM {table} WHERE {field} < ?", (bound,)).rowcount

        # The privacy change also applies to retained legacy *paths* in the DB.
        # Existing counts and all other fields survive. Do not migrate or delete
        # anything on the first-run approval hold above.
        redacted = 0
        for rowid, features in db.execute("SELECT rowid,features FROM observations WHERE layer='browser' AND features IS NOT NULL"):
            prior = json.loads(features)
            safe = normalize_feature_paths(prior)
            if safe != prior:
                db.execute("UPDATE observations SET features=? WHERE rowid=?",
                           (json.dumps(safe, separators=(",", ":"), sort_keys=True), rowid))
                redacted += 1
        pending = bool(state and state[0]) or bool(sum(deleted.values()) or redacted)
        if pending:
            db.execute("UPDATE retention_v1 SET vacuum_pending=1 WHERE id=1")

    result = {"status": "ok", **report, "deleted": deleted, "structural_rows": redacted, "vacuumed": False}
    if pending:
        try:
            # A retained WAL would defeat expiry even after DELETE/VACUUM.
            if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                raise sqlite3.OperationalError("checkpoint busy")
            db.execute("VACUUM")
            if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                raise sqlite3.OperationalError("checkpoint busy")
            with db:
                db.execute("UPDATE retention_v1 SET vacuum_pending=0 WHERE id=1")
            result["vacuumed"] = True
        except sqlite3.Error:
            # Keep the durable pending bit; retry compaction on the next run.
            result.update(status="partial", reason="vacuum_pending")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--audit", action="store_true", help="counts/dates only, never write")
    args = parser.parse_args(argv)
    target = store.db_path()
    now = time.time()
    if args.audit:
        with closing(store.connect_readonly(target)) as db:
            print(json.dumps(audit(db, now), sort_keys=True))
        return 0
    # VACUUM needs a temporary copy. Enforce the crawl's storage floor too.
    size = target.stat().st_size if target.exists() else 0
    try:
        store.require_free(max(5.0, 2 * size / 1e9 + 1), "learning retention", target)
        with closing(store.connect(target, timeout=2)) as db:
            result = expire(db, now)
    except (OSError, RuntimeError, sqlite3.Error, ValueError, TypeError):
        print("learning retention: unavailable", flush=True)
        return UNAVAILABLE
    print(json.dumps(result, sort_keys=True), flush=True)
    return {"ok": 0, "partial": PARTIAL, "unavailable": UNAVAILABLE}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
