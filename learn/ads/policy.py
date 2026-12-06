#!/usr/bin/env python3
"""Local shadow ledger and qualified learned-cosmetic feed.

T0 is diagnostic only. T1 can be published after a verified public holdout and
seven days in T0 with all matches human-confirmed; the consumer still must
apply a bounded current-node content gate and obey existing pause/undo/OFF.
There is no higher cosmetic tier. No network. Never load T0 as CSS.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from train import atomic_json, require_local_output, fit, load_reviews, read_rows, score

TOKEN = r"[A-Za-z][A-Za-z0-9_-]{2,63}"
SELECTOR = re.compile(r'^(?:div|section|aside|li|figure|td)(?:[.#](' + TOKEN + r')|\[(?:data-ad-slot|data-ad-unit|data-testid|data-component|data-type)="(' + TOKEN + r')"\])$')
HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RID = re.compile(r"^adlearn-[a-f0-9]{24}$")
MAX_SITES, MAX_RULES = 256, 16


def valid_selector(s):
    m = SELECTOR.fullmatch(s or "") if isinstance(s, str) else None
    return bool(m and not re.search(r"\d{5}|[a-f0-9]{12,}", m.group(1) or m.group(2), flags=re.I))


def valid_host(h):
    return isinstance(h, str) and len(h) <= 253 and bool(HOST.fullmatch(h))


def as_date(value):
    try:
        d = dt.date.fromisoformat(value)
        return d if d.isoformat() == value else None
    except (ValueError, TypeError):
        return None


def rid(host, selector):
    return "adlearn-" + hashlib.sha256((host + "\0" + selector).encode()).hexdigest()[:24]


def model_id(model):
    return hashlib.sha256(json.dumps(model, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def blank():
    return {"schema": 1, "model": None, "rules": {}, "feedback": []}


def load_state(path):
    if not path.exists():
        return blank()
    state = json.loads(path.read_text(encoding="utf8"))
    if state.get("schema") != 1 or not isinstance(state.get("rules"), dict) or not isinstance(state.get("feedback"), list):
        raise ValueError("invalid local policy state")
    return state


def qualification(report):
    h = report["testHuman"]
    return {"provenance": "human-reviewed-public-holdout" if report["qualified"] else "unqualified-shadow", "sites": h["positiveSites"], "positives": h["tp"], "falsePositives": h["fp"], "unknown": h["unknownPredictions"]}


def feedback_match(evt, r):
    return evt.get("id") == r["id"] or evt.get("host") == r["host"]


def apply_feedback(entry, feedback):
    relevant = [e for e in feedback if feedback_match(e, entry)]
    if any(e["action"] in ("undo", "allow") for e in relevant):
        entry["permanent"] = True
    failures = sorted(d for e in relevant if e["action"] == "breakage" and (d := as_date(e["day"])) is not None)
    if len(failures) > 1 and (failures[-1] - failures[-2]).days <= 7:
        entry["permanent"] = True
    first = as_date(entry["first"])
    if failures and failures[-1] >= first:
        first = failures[-1] + dt.timedelta(days=1)
        entry["first"] = first.isoformat()
        entry["days"] = {}
    return first


def update(state, model, report, observations, reviews, today, off=False, consumer_ready=False):
    """Deterministic transition; no reviewed real evidence -> no active feed."""
    mid = model_id(model)
    if state["model"] != mid:
        # Fresh model/hash => fresh observation clock, retain undo/breakage history.
        state = {**blank(), "model": mid, "feedback": state["feedback"]}
    for entry in state["rules"].values():
        apply_feedback(entry, state["feedback"])
    groups = defaultdict(list)
    shadow = {"schema": 1, "asOf": today.isoformat(), "model": mid, "rows": [], "rules": [], "qualification": qualification(report)}
    for r in observations:
        if r.get("kind") != "public" or r.get("arm") != "standard" or not valid_host(r.get("host")):
            continue
        day = as_date(r.get("day"))
        if day is None or day > today or not isinstance(r.get("snapshot"), str) or not r["snapshot"]:
            continue
        s = score(model, r)
        proposed = s >= model["threshold"]
        selector = r.get("selector")
        if proposed:
            shadow["rows"].append({"candidate": r["id"], "site": r["host"], "day": r["day"], "score": round(s, 5), "listMatch": r.get("listMatch"), "guard": r.get("guard") is True, "selector": selector if valid_selector(selector) else None, "review": reviews.get(r["id"])})
        if valid_selector(selector):
            key = rid(r["host"], selector)
            groups[key].append((r, day, proposed))
    for key, rows in groups.items():
        if not any(proposed and r.get("guard") is True for r, _, proposed in rows) and key not in state["rules"]:
            continue
        sample = rows[0][0]
        entry = state["rules"].setdefault(key, {"id": key, "host": sample["host"], "selector": sample["selector"], "first": today.isoformat(), "days": {}, "permanent": False})
        first = apply_feedback(entry, state["feedback"])
        by_day = defaultdict(list)
        for r, day, proposed in rows:
            if first <= day <= today:
                by_day[day.isoformat()].append((r, proposed))
        # A single ambiguous or content match prevents qualifying that day and
        # resets the clock until we obtain new uninterrupted evidence. Unknown
        # is not silently dropped. Aggregate only dates/counts in the ledger.
        for day, rr in sorted(by_day.items()):
            good = all(proposed and r.get("guard") is True and r.get("allMatchesObserved") is True and r.get("referenceMeasured") is True and r.get("listMatch") is False and r.get("layoutVerified") is True and reviews.get(r["id"]) == 1 for r, proposed in rr)
            # Never upgrade a prior content/breakage observation to good merely
            # because the crawler no longer sees that instance. Explicit review
            # can resolve an unknown from the same observation on a later run.
            negative = any(reviews.get(r["id"]) == 0 for r, _ in rr)
            prior = entry["days"].get(day, {})
            negative = negative or prior.get("negative", False)
            identities = hashlib.sha256("\0".join(sorted(r["id"] for r, _ in rr)).encode()).hexdigest()
            # Missing historical rows cannot turn a mixed selector into a clean one.
            conflict = prior.get("conflict", False) or bool(prior and prior.get("identities") != identities)
            entry["days"][day] = {"ok": good and not negative and not conflict, "negative": negative, "conflict": conflict, "matches": len(rr), "identities": identities}
    active = {}
    for key, entry in sorted(state["rules"].items()):
        final = sorted(entry["days"])
        # Start after the most recent invalid/unknown day. No gaps in required
        # nightly evidence; stale rules expire rather than hide indefinitely.
        bad = max([d for d in final if not entry["days"][d]["ok"]], default="")
        good = [as_date(d) for d in final if d > bad and entry["days"][d]["ok"]]
        streak = []
        for day in good:
            if streak and (day - streak[-1]).days != 1:
                streak = []
            streak.append(day)
        time_ready = len(streak) >= 8 and (streak[-1] - streak[0]).days >= 7 and (today - streak[-1]).days <= 2
        ready = bool(report["qualified"] and consumer_ready and time_ready and not off and not entry["permanent"])
        shadow["rules"].append({"id": key, "host": entry["host"], "selector": entry["selector"], "tier": "T1" if ready else "T0", "verifiedDays": len(streak), "held": "feedback" if entry["permanent"] else "OFF" if off else "holdout" if not report["qualified"] else "no-qualified-consumer" if not consumer_ready else "shadow-evidence" if not time_ready else None})
        if ready:
            if (entry["host"] not in active and len(active) >= MAX_SITES) or len(active.get(entry["host"], [])) >= MAX_RULES:
                shadow["rules"][-1].update(tier="T0", held="feed-cap")
                continue
            host_rules = active.setdefault(entry["host"], [])
            host_rules.append({"id": key, "selector": entry["selector"], "tier": "T1", "guard": "paid-shell-v1", "evidence": {"reviewed": True, "first": streak[0].isoformat(), "last": streak[-1].isoformat(), "days": len(streak), "matches": sum(entry["days"][d.isoformat()]["matches"] for d in streak)}})
    feed = {"schema": 1, "model": mid, "generatedAt": today.isoformat(), "qualification": qualification(report), "sites": {h: r for h,r in active.items() if r}}
    return state, shadow, feed


def publish(args):
    rows = read_rows(args.data)
    more = read_rows(args.observations) if args.observations else []
    combined = rows + more
    if len({r["id"] for r in combined}) != len(combined):
        raise ValueError("observations and fit dataset must not duplicate candidate IDs")
    reviews = load_reviews(args.reviews, combined)
    model, report = fit(rows, reviews, more)
    state_path = args.out / "adlearn-state.json"
    state = load_state(state_path)
    # Until the cosmetic owner integrates and tests the guarded consumer, the
    # actual CLI has NO switch to activate a learned rule. Unit tests exercise
    # the future transition using consumer_ready=True against fixtures only.
    state, shadow, feed = update(state, model, report, combined, reviews, dt.date.today(), off=(args.out / "OFF").exists(), consumer_ready=False)
    atomic_json(state_path, state)
    atomic_json(args.out / "learned-cosmetic-T0.json", shadow)
    atomic_json(args.out / "learned-cosmetic-T1.json", feed)
    print(f"T0: {len(shadow['rows'])} candidate observations / {len(shadow['rules'])} stable guarded rules; T1: {sum(map(len,feed['sites'].values()))} (guarded integration not yet active)")


def add_feedback(args):
    state_path = args.out / "adlearn-state.json"
    state = load_state(state_path)
    if args.id and not RID.fullmatch(args.id) or args.host and not valid_host(args.host):
        raise ValueError("invalid rule id or exact site")
    state["feedback"].append({"action": args.action, "day": dt.date.today().isoformat(), **({"id": args.id} if args.id else {"host": args.host})})
    atomic_json(state_path, state)
    # Remove the named rule/site from an existing active feed immediately. A
    # consumer must gate/revalidate active holds and restore on feedback too.
    path = args.out / "learned-cosmetic-T1.json"
    if path.exists():
        feed = json.loads(path.read_text(encoding="utf8"))
        feed["sites"] = {h: [r for r in rules if r["id"] != args.id] for h, rules in feed.get("sites", {}).items() if h != args.host}
        feed["sites"] = {h: rules for h, rules in feed["sites"].items() if rules}
        atomic_json(path, feed)
    print("Recorded local feedback; affected rule/site withdrawn.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest="command", required=True)
    pub = commands.add_parser("publish")
    pub.add_argument("--data", type=Path, action="append", required=True)
    pub.add_argument("--observations", type=Path, action="append", default=[])
    pub.add_argument("--reviews", type=Path, action="append", default=[])
    pub.add_argument("--out", type=Path, required=True)
    fb = commands.add_parser("feedback")
    fb.add_argument("--out", type=Path, required=True)
    fb.add_argument("--action", choices=("breakage", "undo", "allow"), required=True)
    scope = fb.add_mutually_exclusive_group(required=True)
    scope.add_argument("--id")
    scope.add_argument("--host")
    args = p.parse_args()
    require_local_output(args.out)
    args.out.mkdir(parents=True, exist_ok=True, mode=0o700)
    # The feedback writer and publication cannot race an undo out of the ledger.
    lock = args.out / "adlearn.lock"
    with lock.open("a", encoding="utf8") as fd:
        fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
        (publish if args.command == "publish" else add_feedback)(args)


if __name__ == "__main__":
    main()
