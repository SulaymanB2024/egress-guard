"""Outcome rules shared by evaluation production and read-only presentation."""
from collections import Counter

PROFILES = ("quick", "core", "browser", "fingerprint", "tracking")
STATUSES = ("PASS", "FAIL", "LEAK", "ERROR", "NOT_TESTED")


def complete_checks(checks, *, required_profiles=PROFILES):
    rows = list(checks)
    present = {row.get("profile") for row in rows}
    for profile in required_profiles:
        if profile not in present:
            rows.append({"id": "missing:" + profile, "profile": profile, "name": profile.title(),
                         "status": "NOT_TESTED", "duration_ms": 0, "findings": [],
                         "detail": "This profile has no recorded result."})
    return rows


def summarize(checks, *, required_profiles=()):
    rows = complete_checks(checks, required_profiles=required_profiles)
    if any(row.get("status") not in STATUSES for row in rows):
        raise ValueError("Unknown evaluation status")
    counts = Counter(row["status"] for row in rows)
    status = ("FAIL" if counts["FAIL"] or counts["ERROR"] else "ATTENTION" if counts["LEAK"]
              else "INCOMPLETE" if counts["NOT_TESTED"] or not rows else "PASS")
    return status, {key.lower(): counts[key] for key in STATUSES}
