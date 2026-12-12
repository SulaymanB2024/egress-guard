"""Outcome rules shared by evaluation production and read-only presentation."""
from collections import Counter
from datetime import datetime
import math
import time

STALE_SECONDS = 36 * 3600
PROFILES = ("quick", "core", "browser", "fingerprint", "tracking")
STATUSES = ("PASS", "FAIL", "LEAK", "ERROR", "NOT_TESTED")


def observation_time(value):
    if isinstance(value, str):
        try:
            date = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if date.tzinfo is None:
                return None
            value = date.timestamp()
        except (ValueError, OverflowError):
            return None
    return value if type(value) in (int, float) and 0 < value < math.inf else None


def complete_checks(checks, *, required_profiles=PROFILES):
    rows = list(checks)
    present = {row.get("profile") for row in rows}
    for profile in required_profiles:
        if profile not in present:
            rows.append({"id": "missing:" + profile, "profile": profile, "name": profile.title(),
                         "status": "NOT_TESTED", "duration_ms": 0, "findings": [],
                         "detail": "This profile has no recorded result."})
    return rows


def summarize(checks, *, required_profiles=(), now=None, generated_at=None):
    rows = complete_checks(checks, required_profiles=required_profiles)
    if any(row.get("status") not in STATUSES for row in rows):
        raise ValueError("Unknown evaluation status")
    counts = Counter(row["status"] for row in rows)
    status = ("FAIL" if counts["FAIL"] or counts["ERROR"] else "ATTENTION" if counts["LEAK"]
              else "INCOMPLETE" if counts["NOT_TESTED"] or not rows else "PASS")
    # Stored observations retain their historical counts, but stale coverage
    # cannot qualify a new run. Undated rows are in-process checks.
    if status == "PASS":
        now = time.time() if now is None else now
        dates = [row["generated_at"] for row in rows if "generated_at" in row]
        if generated_at is not None:
            dates.append(generated_at)
        for value in dates:
            stamp = observation_time(value)
            if stamp is None or not now - STALE_SECONDS <= stamp <= now + 300:
                status = "INCOMPLETE"
                break
    return status, {key.lower(): counts[key] for key in STATUSES}
