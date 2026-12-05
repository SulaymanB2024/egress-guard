"""Bounded, read-only presentation of local evaluations and learning health.

This module never runs tests, changes policy, imports a model, or opens a database.
Missing, invalid, incomplete and stale reports cannot become a passing result.
"""
from __future__ import annotations

from datetime import datetime
import json
import math
import os
from pathlib import Path
import stat
import time
try:
    from .evaluation_outcome import PROFILES, complete_checks, summarize
    from .fingerprint_report import read_fingerprint_summary
except ImportError:  # source-only legacy Mac adapter
    from evaluation_outcome import PROFILES, complete_checks, summarize
    from fingerprint_report import read_fingerprint_summary

STALE_SECONDS = 36 * 3600
MAX_BYTES = 1024 * 1024
CHECK_STATES = {"PASS", "FAIL", "LEAK", "ERROR", "NOT_TESTED"}


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                return None
            raw = handle.read(MAX_BYTES + 1)
        value = json.loads(raw) if len(raw) <= MAX_BYTES else None
        return value if isinstance(value, dict) else None
    except (OSError, ValueError):
        return None


def _moment(value):
    if isinstance(value, str):
        try:
            date = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if date.tzinfo is None:
                return None
            value = date.timestamp()
        except (ValueError, OverflowError):
            return None
    return value if type(value) in (int, float) and math.isfinite(value) and value > 0 else None


def _text(value, limit=300):
    return " ".join(value.split())[:limit] if isinstance(value, str) else ""


def read_evaluations(state, *, now=None):
    now = time.time() if now is None else now
    result = {"state": "unavailable", "available": False, "status": "NOT_TESTED", "checked_at": now,
              "generated_at": None, "stale": False,
              "summary": {"passed": 0, "failed": 0, "skipped": 0, "leaks": 0, "total": 0},
              "suites": [], "detail": "No local evaluation has been recorded. Run the privacy evaluation suite."}
    data = _read(Path(state) / "evaluations" / "latest.json")
    if not data:
        return result
    generated = _moment(data.get("generated_at"))
    checks = data.get("checks")
    profiles = data.get("profiles")
    if (data.get("schema") != 1 or not generated or generated > now + 300
            or not isinstance(profiles, list) or not 1 <= len(profiles) <= len(PROFILES)
            or any(not isinstance(profile, str) or profile not in PROFILES for profile in profiles)
            or len(set(profiles)) != len(profiles)
            or not isinstance(checks, list) or not 1 <= len(checks) <= 500
            or any(not isinstance(row, dict) or not isinstance(row.get("status"), str)
                   or row["status"] not in CHECK_STATES
                   or not isinstance(row.get("profile"), str) or row["profile"] not in PROFILES
                   or (row["profile"] not in profiles and row["status"] != "NOT_TESTED")
                   or not isinstance(row.get("id"), str) or not 1 <= len(row["id"]) <= 160 for row in checks)
            or len({row["id"] for row in checks}) != len(checks)):
        result["detail"] = "The local evaluation report is invalid. Run the suite again."
        return result
    checks = complete_checks(checks)
    # Recompute the outcome from individual checks; a forged or inconsistent summary is never trusted.
    status, summary = summarize(checks)
    counts = {key: summary[key.lower()] for key in CHECK_STATES}
    stale = now - generated > STALE_SECONDS
    suites = []
    for row in checks:
        raw_status = row["status"]
        suites.append({"name": _text(row.get("name") or row.get("id"), 100) or "Evaluation",
                       "state": raw_status, "status": raw_status, "profile": _text(row.get("profile"), 40),
                       "passed": int(raw_status == "PASS"), "failed": int(raw_status in ("FAIL", "ERROR")),
                       "skipped": int(raw_status == "NOT_TESTED"), "leaks": int(raw_status == "LEAK"),
                       "checked_at": _moment(row.get("generated_at")) or generated, "detail": _text(row.get("detail"))})
    result.update(state="stale" if stale else "available", available=True, status=status, generated_at=generated, stale=stale,
                  profiles=profiles,
                  age_seconds=max(0, now - generated), suites=suites,
                  summary={"passed": counts["PASS"], "failed": counts["FAIL"] + counts["ERROR"],
                           "skipped": counts["NOT_TESTED"], "leaks": counts["LEAK"], "total": len(checks)},
                  detail=("Results are older than 36 hours. Run the suite again." if stale
                          else _text(data.get("interpretation")) or "Results apply to the listed test profiles."))
    lab = read_fingerprint_summary(data.get("fingerprint_lab"))
    lab_at = _moment(lab.get("generated_at")) if lab else None
    if lab is not None and lab_at and lab_at <= now + 300:
        lab["stale"] = now - lab_at > STALE_SECONDS
        result["fingerprint_lab"] = lab
    result["mixed_sources"] = data.get("mixed_sources") is True
    runs = data.get("profile_runs")
    if isinstance(runs, dict):
        result["profile_runs"] = {profile: {"generated_at": _moment(row.get("generated_at")),
                                              "status": _text(row.get("status"), 30)}
                                  for profile, row in runs.items() if profile in PROFILES and isinstance(row, dict)}
    return result


def read_learning_health(state, *, now=None):
    now = time.time() if now is None else now
    result = {"status": "unavailable", "stale": True, "steps": {}, "last_run": None}
    data = _read(Path(state) / "learn" / "health.json")
    if not data or data.get("schema_version") != 1 or data.get("status") not in ("running", "ok", "degraded"):
        return result
    started, finished = _moment(data.get("started_at")), _moment(data.get("completed_at"))
    at = finished or started
    if not at or at > now + 300 or not isinstance(data.get("steps"), dict) or len(data["steps"]) > 50:
        return result
    steps = {}
    for name, step in data["steps"].items():
        if not isinstance(step, dict) or step.get("status") not in ("pending", "running", "ok", "failed", "skipped", "unavailable", "partial", "frozen"):
            return result
        steps[_text(name, 100)] = {"status": step["status"],
                                  "last_success_at": _moment(step.get("last_success_at")),
                                  "error_type": _text(step.get("error_type"), 80)}
    return {"status": data["status"], "stale": now - at > STALE_SECONDS,
            "age_seconds": max(0, now - at), "steps": steps, "last_run": started,
            "completed_at": finished}
