"""Bounded, read-only presentation of local evaluations and learning health.

This module never runs tests, changes policy, imports a model, or opens a database.
Missing, invalid, incomplete and stale reports cannot become a passing result.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import time
try:
    from .evaluation_outcome import PROFILES, STALE_SECONDS, complete_checks, observation_time as _moment, summarize
    from .fingerprint_report import read_fingerprint_summary
except ImportError:  # source-only legacy Mac adapter
    from evaluation_outcome import PROFILES, STALE_SECONDS, complete_checks, observation_time as _moment, summarize
    from fingerprint_report import read_fingerprint_summary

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
    runs = data.get("profile_runs", {})
    if (data.get("schema") != 1 or not generated or generated > now + 300 or not isinstance(runs, dict)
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
    # Legacy reports have only a header time. Never let a newer header or
    # profile refresh an older observation from a retained run.
    run_times = {}
    for profile in profiles:
        if profile in runs:
            run = runs[profile]
            stamp = _moment(run.get("generated_at")) if isinstance(run, dict) else None
            if not stamp or stamp > now + 300:
                result["detail"] = "The local evaluation report has invalid dates. Run the suite again."
                return result
            run_times[profile] = stamp
    checks = complete_checks(checks)
    for row in checks:
        checked = _moment(row.get("generated_at", run_times.get(row["profile"], generated)))
        if not checked or checked > now + 300:
            result["detail"] = "The local evaluation report has invalid dates. Run the suite again."
            return result
        row["generated_at"] = checked
    generated = min(generated, *run_times.values(), *(row["generated_at"] for row in checks))
    # Recompute the outcome from individual checks; a forged or inconsistent summary is never trusted.
    status, summary = summarize(checks, now=now, generated_at=generated)
    counts = {key: summary[key.lower()] for key in CHECK_STATES}
    stale = now - generated > STALE_SECONDS
    suites = []
    for row in checks:
        raw_status = row["status"]
        suites.append({"name": _text(row.get("name") or row.get("id"), 100) or "Evaluation",
                       "state": raw_status, "status": raw_status, "profile": _text(row.get("profile"), 40),
                       "passed": int(raw_status == "PASS"), "failed": int(raw_status in ("FAIL", "ERROR")),
                       "skipped": int(raw_status == "NOT_TESTED"), "leaks": int(raw_status == "LEAK"),
                       "checked_at": row["generated_at"], "detail": _text(row.get("detail"))})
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
    if "profile_runs" in data:
        result["profile_runs"] = {}
        for profile, stamp in run_times.items():
            rows = [row for row in checks if row["profile"] == profile]
            result["profile_runs"][profile] = {
                "generated_at": stamp,
                "status": summarize(rows, now=now, generated_at=stamp)[0],
            }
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
