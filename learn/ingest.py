"""Bounded browser aggregates admitted by the local native receiver, never by HTTP.

No client-selected path, executable, URL, SQL, query value or cookie value is accepted.
The store is the same aggregate store used by the offline learner.
"""
from __future__ import annotations

from datetime import date, timedelta
import math
import re
import json
import stat
import os
import time

from . import store
from .path_privacy import decode_key, encode_key, normalize_path

MAX_BYTES = 256 * 1024
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{1,63}")
KEY = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
GROUPS = {"types", "paths", "blocked_paths", "hosts", "qnames", "blocked_by", "learned", "consent", "email"}
SCALARS = {"first_ts_min", "last_ts_max", "id_cookie", "id_query", "beacon"} | {
    f"decisions_{state}_max" for state in ("shadow", "active", "demoted", "undone")}


def _host(value):
    return isinstance(value, str) and HOST.fullmatch(value) is not None


def _number(value):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 10**12


def validate(batch: object) -> tuple[list[dict], list[dict]]:
    """Validate the entire batch before any persistent side effect. No arbitrary feature text."""
    if (not isinstance(batch, dict) or set(batch) != {"schema", "observations", "feedback"}
            or type(batch["schema"]) is not int or batch["schema"] != 1):
        raise ValueError("invalid batch")
    rows, feedback = batch["observations"], batch["feedback"]
    if not isinstance(rows, list) or len(rows) > 2000 or not isinstance(feedback, list) or len(feedback) > 200:
        raise ValueError("batch count limit")
    accepted = []
    for row in rows:
        if (not isinstance(row, dict) or set(row) - {"day", "layer", "actor", "host", "site", "count", "blocked", "features"}
                or row.get("layer") != "browser" or not _host(row.get("actor")) or not _host(row.get("host"))
                or row.get("site") is not None and not _host(row["site"])):
            raise ValueError("invalid observation")
        count, blocked = row.get("count"), row.get("blocked")
        if any(type(n) is not int or not 0 <= n <= 1_000_000 for n in (count, blocked)) or blocked > count:
            raise ValueError("invalid counts")
        if "day" in row:
            day = date.fromisoformat(row["day"])
            if not date.today() - timedelta(days=7) <= day <= date.today():
                raise ValueError("invalid observation day")
        features = row.get("features", {})
        if not isinstance(features, dict) or len(features) > 24:
            raise ValueError("invalid features")
        for name, value in features.items():
            if name in SCALARS:
                if not _number(value):
                    raise ValueError("invalid feature number")
            elif name in GROUPS:
                if (not isinstance(value, dict) or len(value) > 24 or any(
                        not isinstance(k, str) or KEY.fullmatch(k) is None or not _number(v) for k, v in value.items())):
                    raise ValueError("invalid feature group")
            else:
                raise ValueError("unknown feature")
        safe_features = dict(features)
        for group in ("paths", "blocked_paths"):
            if group not in features:
                continue
            normalized = {}
            for key, count in features[group].items():
                path, cut = decode_key(key)
                # A cut may hide the rest of an identifier. Do not store partial, reversible prefixes.
                path = None if cut else normalize_path(path)
                if path:
                    key = encode_key(path[:200])
                    normalized[key] = normalized.get(key, 0) + count
            safe_features[group] = normalized
        accepted.append({**row, "features": safe_features})
    events = []
    for event in feedback:
        if (not isinstance(event, dict) or set(event) - {"host", "signal", "site", "detail"}
                or not _host(event.get("host")) or event.get("signal") not in store.SIGNALS
                or event.get("site") is not None and not _host(event["site"])):
            raise ValueError("invalid feedback")
        # Feedback prose is unnecessary for classification and can contain an address. Keep the bounded signal only.
        events.append({"host": event["host"], "signal": event["signal"], "site": event.get("site"), "detail": None})
    return accepted, events


def ingest(batch: object) -> dict:
    rows, events = validate(batch)
    target = store.db_path()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = target.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or directory.st_mode & 0o077:
        raise ValueError("private learning directory required")
    if os.path.lexists(target):
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError("private learning database required")
    # The learner's shared merger retains min/max semantics. One transaction keeps feedback and observations atomic.
    db = store.connect(target, timeout=1)
    try:
        db.execute("PRAGMA busy_timeout=1000")
        db.execute("BEGIN IMMEDIATE")
        for row in rows:
            key = (row.get("day") or store.today(), "browser", row["actor"], row["host"])
            prior = db.execute("SELECT features FROM observations WHERE day=? AND layer=? AND actor=? AND host=?", key).fetchone()
            features = store._merge(json.loads(prior[0]) if prior and prior[0] else {}, row.get("features", {}))
            db.execute("INSERT INTO observations(day,layer,actor,host,site,count,blocked,features) VALUES(?,?,?,?,?,?,?,?) "
                       "ON CONFLICT(day,layer,actor,host) DO UPDATE SET count=count+excluded.count,blocked=blocked+excluded.blocked,features=excluded.features",
                       (*key, row.get("site"), row["count"], row["blocked"], json.dumps(features, separators=(",", ":"))))
        db.executemany("INSERT INTO feedback(ts,layer,site,host,signal,detail) VALUES(?,?,?,?,?,?)",
                       [(time.time(), "browser", event["site"], event["host"], event["signal"], None) for event in events])
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()
    return {"observations": len(rows), "feedback": len(events)}
