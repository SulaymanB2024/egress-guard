"""Atomic private per-profile observations; a quick run cannot refresh older evidence."""
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
import time
import uuid

from .evaluation_outcome import PROFILES, STATUSES, complete_checks, observation_time, summarize

MAX_REPORT = 1024 * 1024


def read_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REPORT:
            raise ValueError("Report must be a bounded regular file")
        raw = stream.read(MAX_REPORT + 1)
    if len(raw) > MAX_REPORT:
        raise ValueError("Report too large")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("Expected report object")
    return value


def _payload(report):
    value = (json.dumps(report, indent=2, allow_nan=False) + "\n").encode()
    if len(value) > MAX_REPORT:
        raise ValueError("Report too large")
    return value


def _moment(value):
    stamp = observation_time(value)
    if stamp is None or stamp > time.time() + 300:
        raise ValueError("Invalid observation timestamp")
    return stamp


def _snapshot(report, profile):
    generated = report.get("generated_at")
    _moment(generated)
    if not isinstance(report.get("checks"), list) or not isinstance(report.get("source", {}), dict):
        raise ValueError("Invalid profile record")
    # Only undated checks inherit the run time. Explicit dates survive both
    # legacy migration and every subsequent reload of the profile.
    rows = [{"generated_at": generated, **row} for row in report["checks"]
            if isinstance(row, dict) and row.get("profile") == profile]
    if (not 1 <= len(rows) <= 500 or any(row.get("status") not in STATUSES or not isinstance(row.get("id"), str) or not 1 <= len(row["id"]) <= 160 for row in rows)
            or len({row["id"] for row in rows}) != len(rows)):
        raise ValueError("Invalid profile observations")
    for row in rows:
        _moment(row["generated_at"])
    snapshot = {"schema": 1, "generated_at": generated, "run_id": report.get("run_id"), "profiles": [profile],
                "source": report.get("source", {}), "interpretation": report.get("interpretation", "Controlled development observations."),
                "checks": rows, "exposures": [row for row in report.get("exposures", []) if isinstance(row, dict) and row.get("profile") == profile]}
    if profile == "fingerprint":
        for key in ("fingerprint_lab", "tools"):
            if key in report:
                snapshot[key] = report[key]
    if profile == "browser":
        for key in ("browser_artifact", "browser_regex"):
            if key in report:
                snapshot[key] = report[key]
    snapshot["status"], snapshot["summary"] = summarize(rows, generated_at=generated)
    return snapshot


def _atomic(target, payload):
    fd, name = tempfile.mkstemp(prefix=".evaluation-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600); stream.write(payload); stream.flush(); os.fsync(stream.fileno())
        os.replace(name, target)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def publish(report, directory):
    directory = Path(directory); directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Evaluation directory must be a real directory")
    os.chmod(directory, 0o700)
    report.setdefault("generated_at", datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    report.setdefault("run_id", uuid.uuid4().hex)
    selected = report.get("profiles", [profile for profile in PROFILES if any(row.get("profile") == profile for row in report.get("checks", []))])
    if not isinstance(selected, list) or not selected or any(profile not in PROFILES for profile in selected) or len(set(selected)) != len(selected):
        raise ValueError("Invalid selected evaluation profiles")
    fresh = {profile: _snapshot(report, profile) for profile in selected}
    # Serialize publication across explicit runs; the reader only sees atomic
    # latest.json replacements. The lock itself has a bounded acquisition time.
    lock = os.open(directory / ".publication.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(lock).st_mode):
            raise ValueError("Publication lock must be a regular file")
        os.fchmod(lock, 0o600)
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB); break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError("Another evaluation is publishing; retry this explicit run")
                time.sleep(.02)
        latest = directory / "latest.json"
        try:
            prior = read_json(latest)
        except (OSError, ValueError):
            prior = {}
        if not isinstance(prior.get("profiles", []), list) or not isinstance(prior.get("checks", []), list):
            prior = {}
        records = {}
        for profile in PROFILES:
            try:
                saved = read_json(directory / ("latest-" + profile + ".json"))
                if saved.get("schema") != 1 or saved.get("profiles") != [profile]:
                    raise ValueError("Invalid stored profile")
                records[profile] = _snapshot(saved, profile)
            except (OSError, ValueError, TypeError):
                # One-time migration of a pre-profile complete report. Check
                # timestamps in merged records must never be refreshed here.
                if prior.get("schema") == 1 and profile in prior.get("profiles", []):
                    try:
                        history = prior.get("profile_runs", {})
                        if not isinstance(history, dict):
                            raise ValueError("Invalid profile history")
                        meta = history.get(profile, {})
                        if not isinstance(meta, dict) or (profile in history and "generated_at" not in meta):
                            raise ValueError("Invalid profile observation date")
                        inherited = {**prior, **{key: meta[key] for key in ("generated_at", "run_id", "source") if key in meta}}
                        records[profile] = _snapshot(inherited, profile)
                    except (ValueError, TypeError):
                        pass
        records.update(fresh)
        merged = {"schema": 1, "run_id": report["run_id"],
                  "generated_at": min((row["generated_at"] for row in records.values()), key=_moment),
                  "profiles": [profile for profile in PROFILES if profile in records],
                  "untested_profiles": [profile for profile in PROFILES if profile not in records],
                  "last_run": {"generated_at": report["generated_at"], "run_id": report["run_id"], "profiles": selected, "source": report.get("source", {})},
                  "profile_runs": {}, "checks": [], "exposures": [],
                  "interpretation": "Latest observations are retained per profile. Each profile keeps its own timestamp, source and artifact; a quick run does not refresh older evidence."}
        source_keys = set()
        for profile in PROFILES:
            if profile not in records:
                continue
            record = records[profile]
            meta = {key: record.get(key) for key in ("generated_at", "run_id", "source", "status")}
            if profile == "fingerprint" and isinstance(record.get("fingerprint_lab"), dict):
                meta["artifact"] = record["fingerprint_lab"].get("artifact")
            if profile == "browser" and isinstance(record.get("browser_artifact"), dict):
                meta["artifact"] = record["browser_artifact"]
            merged["profile_runs"][profile] = meta
            source_keys.add(json.dumps(record.get("source", {}), sort_keys=True, allow_nan=False))
            merged["checks"].extend(record["checks"]); merged["exposures"].extend(record.get("exposures", []))
            for key in ("fingerprint_lab", "tools", "browser_artifact", "browser_regex"):
                if key in record:
                    merged[key] = record[key]
        merged["mixed_sources"] = len(source_keys) > 1
        merged["source"] = records[selected[-1]].get("source", {}) if not merged["mixed_sources"] else {"revision": None, "dirty": None, "mixed": True}
        merged["generated_at"] = min(merged["generated_at"], *(row["generated_at"] for row in merged["checks"]), key=_moment)
        merged["checks"] = complete_checks(merged["checks"])
        merged["status"], merged["summary"] = summarize(merged["checks"], generated_at=merged["generated_at"])
        old = {row.get("id"): row.get("status") for row in prior.get("checks", []) if isinstance(row, dict) and isinstance(row.get("id"), str)}
        merged["changes"] = [{"id": row["id"], "before": old[row["id"]], "after": row["status"]}
                             for row in merged["checks"] if row["id"] in old and old[row["id"]] != row["status"]]
        payload = _payload(merged)
        for profile, record in records.items():
            if profile in fresh or not (directory / ("latest-" + profile + ".json")).exists():
                _atomic(directory / ("latest-" + profile + ".json"), _payload(record))
        if prior.get("schema") == 1:
            _atomic(directory / "previous.json", _payload(prior))
        _atomic(latest, payload)
        report.clear(); report.update(merged)
        return latest
    finally:
        os.close(lock)
