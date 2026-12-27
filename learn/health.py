"""Small, private, atomic health record for the existing nightly learning job.

Only module names, timestamps and error classes are recorded. Exceptions may
contain browsing destinations or paths, so their messages never enter this file.
No scheduler or enforcement decision depends on this diagnostic record.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import tempfile
import time

from learn import store

SCHEMA_VERSION = 1
MAX_FAILURES = 20
MAX_BYTES = 64 * 1024
STALE_SECONDS = 36 * 3600
# Only evidence steps opt into these exit meanings. A generic nonzero exit
# elsewhere remains a failure, not a claimed partial observation.
UNAVAILABLE, PARTIAL = 69, 75


def health_path() -> Path:
    return store.learn_dir() / "health.json"


def read_health(path: Path | None = None, *, now: float | None = None) -> dict:
    """Read without creating directories, changing permissions or opening SQLite."""
    path = path or health_path()
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("oversized health record")
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported health record")
        if data.get("status") not in {"running", "ok", "degraded"} or not isinstance(data.get("steps"), dict):
            raise ValueError("invalid health record")
        if not all(isinstance(step, dict) for step in data["steps"].values()):
            raise ValueError("invalid step record")
        if not isinstance(data.get("failures"), list):
            raise ValueError("invalid failure history")
        at = data.get("completed_at") if data.get("status") != "running" else data.get("started_at")
        if type(at) not in (int, float) or not math.isfinite(at):
            raise ValueError("invalid timestamp")
        age = max(0.0, (time.time() if now is None else now) - at)
        return {**data, "age_seconds": age, "stale": age > STALE_SECONDS}
    except (OSError, ValueError, TypeError, RecursionError):
        return {"schema_version": SCHEMA_VERSION, "status": "unavailable", "steps": {}, "failures": [],
                "age_seconds": None, "stale": True}


def write_health(data: dict, path: Path | None = None) -> None:
    """A reader sees one complete generation, with no raw exception details."""
    path = path or health_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    body = json.dumps(data, separators=(",", ":"), sort_keys=True, allow_nan=False).encode() + b"\n"
    if len(body) > MAX_BYTES:
        raise ValueError("health record exceeds limit")
    descriptor, name = tempfile.mkstemp(prefix=".health-", dir=path.parent)
    pending = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(pending, path)
    finally:
        pending.unlink(missing_ok=True)


def _count(value) -> int:
    return value if type(value) is int and value >= 0 else 0


class RunHealth:
    def __init__(self, steps: tuple[str, ...], path: Path | None = None):
        self.path = path or health_path()
        now = time.time()
        previous = read_health(self.path, now=now)
        old_steps = previous.get("steps", {})
        self.data = {"schema_version": SCHEMA_VERSION, "status": "running", "started_at": now,
                     "completed_at": None, "duration_seconds": None,
                     "steps": {name: {"status": "pending", "last_success_at":
                                      (old_steps.get(name) or {}).get("last_success_at"),
                                      "runs_without_data": _count((old_steps.get(name) or {}).get("runs_without_data"))}
                               for name in steps},
                     "failures": previous.get("failures", [])[-MAX_FAILURES:]}
        self.write_failed = False
        self.persist()

    def persist(self) -> None:
        try:
            write_health(self.data, self.path)
        except (OSError, ValueError) as exc:
            # Diagnostics must not stop independent learning steps from running.
            self.write_failed = True
            print(f"learning health: could not publish status ({type(exc).__name__})", flush=True)

    def start(self, name: str) -> None:
        step = self.data["steps"][name]
        step.update(status="running", started_at=time.time(), completed_at=None,
                    duration_seconds=None, exit_code=None, error_type=None)
        self.persist()

    def finish(self, name: str, code: int, error_type: str | None = None, *, status: str | None = None) -> None:
        now = time.time()
        step = self.data["steps"][name]
        status = status or ("failed" if code else "ok")
        step.update(status=status, completed_at=now,
                    duration_seconds=round(max(0.0, now - step["started_at"]), 3),
                    exit_code=code, error_type=error_type,
                    runs_without_data=step["runs_without_data"] + 1 if status == "unavailable" else 0)
        if code:
            self.data["failures"].append({"step": name, "at": now, "error_type": error_type, "exit_code": code})
            self.data["failures"] = self.data["failures"][-MAX_FAILURES:]
        elif status == "ok":
            step["last_success_at"] = now
        self.persist()

    def complete(self) -> bool:
        now = time.time()
        failed = any(step["status"] not in {"ok", "frozen"} for step in self.data["steps"].values())
        self.data.update(status="degraded" if failed or self.write_failed else "ok", completed_at=now,
                         duration_seconds=round(max(0.0, now - self.data["started_at"]), 3))
        self.persist()
        return failed or self.write_failed
