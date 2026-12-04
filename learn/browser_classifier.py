"""Offline URL classifier for the Chrome companion (AdFlush, Lee et al., WWW 2024, URL-only subset). Classical ML, no LLMs.

What it learns from: the companion's telemetry (core/telemetry.js) in the learning store, one row per (top site, third
party, day) with request types, the party's host names, up to eight paths seen and up to eight paths blocked and which
list blocked them, plus identifier evidence. Optional extra rows come from batch files (`--batches`, one /learn batch per
line, as tests/browser/telemetry-crawl.mjs writes them; files in <learn dir>/browser-batches/ are always read) while the
owner's own telemetry builds up.

Labels: a path is a tracker when a tracking list blocked it in the browser (EasyPrivacy, the tracker host lists, the
companion's beacon and replay rules) or when EasyPrivacy itself (learn/abp.py) blocks the address; everything else seen is
unlisted. Lists as labels are circular (they teach the model to copy the lists), so the model is used only to rank what the
lists missed, and a candidate also needs behavioural evidence from this Mac: the party received an identifier or a beacon.

Features are what both blocked and passed requests have (learning only from passed requests would leak the label): the
path's and host's lexical shape (length, depth, digits, entropy, extension, tracking and content words), the party's
request-type mix and on how many sites it was seen. Model: gradient-boosted trees (scikit-learn
HistGradientBoostingClassifier), evaluated with out-of-fold predictions grouped by party; the threshold is the lowest score
whose empirical out-of-fold list-label precision is at least --precision, with at least 20 labelled positives above it.
This is validation support, not a confidence guarantee or an independent estimate of real-world precision.

Output: confident unlisted addresses are recorded each night in the store's predictions table (the store-side shadow),
tier T2 for a party that only receives beacons and pixels, T1 for one pages load content from. `publish` moves an address
into the learned-browser-T1/T2 feeds (learn/store.write_feed) only after GATE_DAYS nights of predictions with no breakage
feedback on its party; the companion build compiles the feeds into the off-by-default learned-browser-T1/T2 rulesets, and
in the browser each entry starts in shadow again (browser/core/tiers.js). Quality numbers go to metrics, a report to
<learn dir>/reports/. `rollup` writes the daily browser.* metrics the Mac dashboard reads. Training needs scikit-learn: run it in the uv environment under learn/browser
(`uv run --project learn/browser python -m learn.browser_classifier train`); the dataset and labelling need only the
standard library.
"""
from __future__ import annotations

import argparse
import datetime
import json
import math
import re
import sqlite3
import sys
import time
from collections import defaultdict
from pathlib import Path

from learn import abp, store

MODEL = "browser-url-gbm"
MIN_THRESHOLD_POSITIVES = 20
COMPANION_HOST = "companion.invalid"   # the companion's own snapshot row (browser/core/telemetry.js snapshot)
ROOT = Path(__file__).resolve().parent.parent
# Lists whose blocks count as tracker labels (browser/core/dnr.js categories). Not "learned" (our own output), not modes.
TRACKER_LISTS = {"trackers", "cname", "easyprivacy", "fp-trackers", "beacons", "replay", "easylist"}
# Lists that block a tracker's address in some request types only, and those types: "beacons" blocks third-party pings, so
# the same collection endpoint still goes out as an image or a keepalive fetch (the lab's gap #9, lab/data/learner-fixtures.json).
TYPE_LIMITED_LISTS = {"beacons": frozenset({"ping"})}
# Lists whose rules name a request type and no host or path: "beacons" blocks every third-party ping (browser/core/dnr.js
# compilePrivacy). Their block proves the request type, not that the address is a tracker, so it never stands in for a
# model score. A type-gap address is proposed only when EasyPrivacy holds the very filter the learned rule will be,
# `||host+path^` for every site and request type, and no exception might lift part of it (abp.Matcher.covering);
# otherwise it is held (lab/data/learner-fixtures.json, "dual-use endpoint" and "scoped source rule").
TYPE_WIDE_LISTS = frozenset({"beacons"})
WORDS = ("track", "pixel", "collect", "beacon", "analytic", "event", "log", "stat", "metric", "ads", "adserv", "tag", "gtm",
         "impression", "click", "sync", "match", "cookie", "visit", "telemetry", "measure", "rum", "insight", "conversion",
         "px", "1x1", "count", "hit", "ping", "audience", "segment", "identify", "fingerprint", "fp", "uid", "user",
         "api", "cdn", "static", "asset", "img", "image", "font", "css", "video", "embed", "widget", "player", "media", "upload")
HOST_WORDS = ("ad", "ads", "track", "metric", "analytic", "stat", "pixel", "tag", "log", "collect", "event", "sync", "cdn",
              "static", "img", "api", "media", "video", "font", "assets", "telemetry", "insight", "rum", "beacon")
EXTENSIONS = {"js": 0, "gif": 1, "png": 1, "jpg": 1, "jpeg": 1, "webp": 1, "svg": 1, "ico": 1, "php": 2, "aspx": 2, "asp": 2,
              "cgi": 2, "json": 3, "html": 4, "htm": 4, "css": 5, "woff": 6, "woff2": 6, "ttf": 6, "otf": 6, "mp4": 7, "m3u8": 7,
              "webm": 7, "mp3": 7, "txt": 8, "xml": 8}
TYPES = ("script", "image", "xmlhttprequest", "ping", "sub_frame", "stylesheet", "font", "media", "other", "websocket", "csp_report")
SAFE_PATH = re.compile(r"^/[A-Za-z0-9._~%!$&'()+,;=:@/-]{0,200}$")


def decode_key(key: str) -> tuple[str | None, bool]:
    """A telemetry feature key back to its path or name (browser/core/telemetry.js encodeKey): ":" is "/", "__" is "_",
    "_hh" a byte, a trailing "_zz" marks a cut. Keys written before the encoding (raw paths starting "/") pass through.
    Returns (text, truncated); (None, False) for a malformed key."""
    if key.startswith("/"):
        return key, False
    out, i = bytearray(), 0
    while i < len(key):
        ch = key[i]
        if ch == ":":
            out.append(0x2F)
        elif ch != "_":
            out.extend(ch.encode())
        elif key[i + 1:i + 2] == "_":
            out.append(0x5F)
            i += 1
        elif key[i + 1:i + 3] == "zz":
            return out.decode("utf-8", errors="replace"), True
        else:
            try:
                out.append(int(key[i + 1:i + 3], 16))
            except ValueError:
                return None, False
            i += 2
        i += 1
    return out.decode("utf-8", errors="replace"), False


def never_learn() -> set[str]:
    """The companion's never-learned parties (sign-in, payments, fraud checks, consent tools), read from learner.js."""
    text = (ROOT / "browser" / "core" / "learner.js").read_text(encoding="utf-8")
    block = text[text.index("const NEVER_LEARN = new Set(["):]
    block = block[:block.index("]);")]
    return set(re.findall(r'"([a-z0-9.-]+\.[a-z]+)"', block))


def entities() -> dict[str, int]:
    """The companion's company groups (learner.js ENTITIES): registrable domain -> group. Requests within one group are
    first party (google.com and withgoogle.com), so they never count as a party seen on a site."""
    text = (ROOT / "browser" / "core" / "learner.js").read_text(encoding="utf-8")
    block = text[text.index("const ENTITIES = ["):]
    block = block[:block.index("\n  ];")]
    groups = re.findall(r"\[([^\[\]]*)\]", block[block.index("[") + 1:])
    return {domain: i for i, group in enumerate(groups) for domain in re.findall(r'"([a-z0-9.-]+\.[a-z]+)"', group)}


def entity_of(domain: str, groups: dict[str, int]) -> int | None:
    """The company group of `domain`, or of the company domain it sits under: csp.withgoogle.com is its own registrable
    domain (withgoogle.com is a public suffix) but still Google's."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        group = groups.get(".".join(labels[i:]))
        if group is not None:
            return group
    return None


def related(site: str, party: str, groups: dict[str, int]) -> bool:
    if site == party:
        return True
    group = entity_of(site, groups)
    return group is not None and group == entity_of(party, groups)


OWN_DAYS = 2   # learner.js OWN_DAYS


def own_sites(rows: list[dict], min_days: int = OWN_DAYS) -> set[str]:
    """The owner's own sites: top sites of the owner's telemetry on `min_days` or more days (learner.js ownSite). A party
    the owner opens as a site is their session elsewhere (an assistant side panel, an embedded account), not a tracker.
    Batch rows carry no day (a crawl is not the owner), so they never make a site the owner's."""
    days = defaultdict(set)
    for r in rows:
        if r.get("day"):
            days[r["site"]].add(r["day"])
    return {site for site, seen in days.items() if len(seen) >= min_days}


# ---- dataset -------------------------------------------------------------------------------------------------------

def read_rows(db=None, days: int = 30, batches: list[Path] | None = None) -> list[dict]:
    """Browser observations: {site, party, count, blocked, features}, from the store (last `days`) and batch files."""
    rows = []
    if db is not None:
        since = time.strftime("%Y-%m-%d", time.localtime(time.time() - days * 86400))
        for day, actor, host, count, blocked, features in db.execute(
                "SELECT day, actor, host, count, blocked, features FROM observations WHERE layer='browser' AND day>=?", (since,)):
            rows.append({"site": actor, "party": host, "count": count, "blocked": blocked, "features": json.loads(features or "{}"), "day": day})
    for file in batches or []:
        for line in Path(file).read_text(encoding="utf-8").splitlines():
            try:
                batch = json.loads(line)
            except ValueError:
                continue
            for o in batch.get("observations", []):
                if o.get("layer") == "browser" and o.get("actor") and o.get("host"):
                    rows.append({"site": o["actor"], "party": o["host"], "count": int(o.get("count", 0)),
                                 "blocked": int(o.get("blocked", 0)), "features": o.get("features") or {}})
    return rows


def exact_endpoints(r: dict) -> tuple[str, set[str], set[str]] | None:
    """(host, paths a type-limited list blocked, paths that went out in a type it does not cover) for a row that proves
    all three on one host, else None. A row is per party and counts its host names, paths, lists and types apart, so it
    proves them only when every request went to one host name, every block came from a type-limited list, and no
    request of a type those lists block went out (each blocked request was such a type; each passed one was not)."""
    f = r["features"]
    hosts, by, types = f.get("hosts") or {}, f.get("blocked_by") or {}, f.get("types") or {}
    if len(hosts) != 1 or sum(hosts.values()) != r["count"] or not set(by) <= TYPE_LIMITED_LISTS.keys() or sum(by.values()) != r["blocked"]:
        return None
    covered = set().union(*(TYPE_LIMITED_LISTS[name] for name in (by or TYPE_LIMITED_LISTS)))
    if sum(types.get(t, 0) for t in covered) != r["blocked"]:
        return None
    decoded = lambda name: {path for path, cut in map(decode_key, f.get(name) or {}) if path and not cut}  # noqa: E731
    return next(iter(hosts)), decoded("blocked_paths"), decoded("paths")


def build_dataset(rows: list[dict], matcher: abp.Matcher | None = None) -> list[dict]:
    """One sample per (party, path): label, the evidence behind it and everything the features need."""
    groups = entities()
    party = defaultdict(lambda: {"sites": set(), "third": set(), "count": 0, "types": defaultdict(int), "hosts": defaultdict(int),
                                 "id_query": 0, "id_cookie": 0, "beacon": 0})
    paths = defaultdict(lambda: {"seen": 0, "blocked": 0, "listed": 0, "sites": set(), "cut": False})
    # Type-gap evidence joined on the exact host: (party, path) -> host -> sites where a type-limited list blocked it, and
    # sites where it went out in a type that list does not cover.
    gap = defaultdict(lambda: defaultdict(lambda: {"listed": set(), "passed": set()}))
    for r in rows:
        exact = exact_endpoints(r)
        if exact:
            host, listed_paths, passed_paths = exact
            for path in listed_paths:
                gap[(r["party"], path)][host]["listed"].add(r["site"])
            for path in passed_paths:
                gap[(r["party"], path)][host]["passed"].add(r["site"])
        p, f = party[r["party"]], r["features"]
        p["sites"].add(r["site"])
        if not related(r["site"], r["party"], groups):
            p["third"].add(r["site"])
        p["count"] += r["count"]
        for t, n in (f.get("types") or {}).items():
            p["types"][t] += n
        for h, n in (f.get("hosts") or {}).items():
            p["hosts"][h] += n
        for k in ("id_query", "id_cookie", "beacon"):
            p[k] += int(f.get(k) or 0)
        listed = set((f.get("blocked_by") or {}).keys())
        tracker_block = bool(listed) and listed <= TRACKER_LISTS
        for key, n in (f.get("paths") or {}).items():
            path, cut = decode_key(key)
            if not path:
                continue
            s = paths[(r["party"], path)]
            s["seen"] += n
            s["cut"] |= cut
            s["sites"].add(r["site"])
        for key, n in (f.get("blocked_paths") or {}).items():
            path, cut = decode_key(key)
            if not path:
                continue
            s = paths[(r["party"], path)]
            s["cut"] |= cut
            s["blocked"] += n
            s["sites"].add(r["site"])
            if tracker_block:
                s["listed"] += n
    samples = []
    for (name, path), s in paths.items():
        if not SAFE_PATH.match(path):
            continue
        p = party[name]
        hosts = sorted(p["hosts"], key=lambda h: -p["hosts"][h]) or [name]
        label, why = 0, None
        if s["listed"]:
            label, why = 1, "blocked by a tracking list in the browser"
        elif matcher is not None and not s["blocked"]:
            site = next(iter(sorted(s["sites"])), None)
            hit = next((m for m in (matcher.match(f"https://{h}{path}", site) for h in hosts[:3]) if m), None)
            if hit is not None:
                label, why = 1, f"EasyPrivacy: {hit.text[:80]}"
        # A type-limited list blocked this path on a host in some request types, and it went out from that same host in a
        # type the list does not cover. That alone proves the type split, not a tracker: the host is proposed (gap_hosts,
        # host -> number of sites with either half) only when EasyPrivacy holds the filter the learned rule will be,
        # `||host+path^` with no $domain or type options, and no exception might overlap it (gap_named, host -> the
        # filter), so the learned rule blocks nothing the list would allow. Otherwise it is held (gap_held) and nothing is
        # proposed for it: a block in the browser by another list says nothing about that rule's scope, and a filter
        # scoped to some publishers, types, one URL or another host is not the rule the feed would emit.
        gap_hosts, gap_named, gap_held = {}, {}, {}
        for h, e in sorted(gap.get((name, path), {}).items()):
            if not (e["listed"] and e["passed"]):
                continue
            rule = matcher.covering(h, path) if matcher is not None else None
            if rule is not None:
                gap_hosts[h], gap_named[h] = len(e["listed"] | e["passed"]), f"EasyPrivacy: {rule.text[:80]}"
            else:
                gap_held[h] = len(e["listed"] | e["passed"])
        samples.append({"party": name, "path": path, "cut": s["cut"], "host": hosts[0], "label": label, "why": why, "passed": s["seen"],
                        "type_gap": bool(gap_hosts), "gap_hosts": gap_hosts, "gap_named": gap_named, "gap_held": gap_held,
                        "blocked": s["blocked"], "path_sites": len(s["sites"]), "party_sites": len(p["sites"]), "third_party_sites": len(p["third"]),
                        "count": p["count"], "types": dict(p["types"]), "evidence": p["id_query"] + p["id_cookie"] + p["beacon"]})
    return samples


# ---- features --------------------------------------------------------------------------------------------------------

def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def features(s: dict) -> list[float]:
    path, host = s["path"].lower(), s["host"].lower()
    last = path.rsplit("/", 1)[-1]
    ext = last.rsplit(".", 1)[-1] if "." in last else ""
    ext_class = EXTENSIONS.get(ext, -1 if not ext else 9)
    total = sum(s["types"].values()) or 1
    out = [len(path), path.count("/"), sum(c.isdigit() for c in path), sum(c.isdigit() for c in path) / max(1, len(path)),
           sum(c in "-_.~%" for c in path), entropy(path), len(last), float(ext_class),
           len(host), host.count("."), sum(c.isdigit() for c in host), len(s["party"]),
           math.log1p(s["party_sites"]), math.log1p(s["path_sites"]), math.log1p(s["passed"] + s["blocked"]),
           math.log1p(s["count"] / max(1, s["party_sites"]))]
    out += [float(w in path) for w in WORDS]
    labels = re.split(r"[.-]", host[: -len(s["party"])] if host.endswith(s["party"]) else host)
    out += [float(any(label == w or label.startswith(w) for label in labels if label)) for w in HOST_WORDS]
    out += [s["types"].get(t, 0) / total for t in TYPES]
    return out


FEATURE_NAMES = (["path_len", "path_depth", "path_digits", "path_digit_ratio", "path_special", "path_entropy", "last_len", "ext_class",
                  "host_len", "host_dots", "host_digits", "party_len", "log_party_sites", "log_path_sites", "log_path_requests",
                  "log_requests_per_site"] + [f"word_{w}" for w in WORDS] + [f"host_{w}" for w in HOST_WORDS] + [f"type_{t}" for t in TYPES])


# ---- training --------------------------------------------------------------------------------------------------------

def choose_threshold(scores, labels, precision: float, *, min_support: int = MIN_THRESHOLD_POSITIVES) -> tuple[float, dict]:
    """Lowest score with enough positives at the target empirical list-label precision.

    The scores are out of fold; the threshold is selected on those same labels.
    Twenty positives prevent a two-example 100% result from authorizing rules,
    but do not establish a population precision or confidence bound.
    """
    if not 0 < precision <= 1 or min_support < 1:
        raise ValueError("precision and support must be positive")
    order = sorted(zip(scores, labels), key=lambda x: -x[0])
    positives = sum(labels)
    best, tp, stats = 1.01, 0, {"precision": None, "recall": 0.0, "positives": 0, "negatives": 0}
    for i, (score, label) in enumerate(order, 1):
        tp += label
        p = tp / i
        if p >= precision and tp >= min_support and (i == len(order) or order[i][0] < score):
            best, stats = score, {"precision": round(p, 4), "recall": round(tp / positives, 4) if positives else 0.0,
                                  "positives": int(tp), "negatives": int(i - tp)}
    return best, stats


def train(samples: list[dict], precision: float = 0.95, seed: int = 7) -> dict:
    """Out-of-fold scores for every address, grouped by party: each party is scored by a model that never saw it, so an
    unlisted address is not pushed down for having been a training negative. Returns {scores, threshold, metrics}.
    Needs scikit-learn and numpy."""
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import GroupKFold

    X = np.array([features(s) for s in samples], dtype=float)
    y = np.array([s["label"] for s in samples], dtype=int)
    groups = np.array([s["party"] for s in samples])
    make = lambda: HistGradientBoostingClassifier(max_iter=200, learning_rate=0.08, max_leaf_nodes=31, l2_regularization=1.0,  # noqa: E731
                                                  class_weight="balanced", random_state=seed)
    oof = np.zeros(len(y))
    folds = min(5, len(set(groups)))
    for train_idx, test_idx in GroupKFold(n_splits=folds).split(X, y, groups):
        if len(set(y[train_idx])) < 2:
            continue
        model = make().fit(X[train_idx], y[train_idx])
        oof[test_idx] = model.predict_proba(X[test_idx])[:, 1]
    threshold, at = choose_threshold(oof.tolist(), y.tolist(), precision)
    pred = oof >= 0.5
    tp, fp, fn = int(((pred == 1) & (y == 1)).sum()), int(((pred == 1) & (y == 0)).sum()), int(((pred == 0) & (y == 1)).sum())
    metrics = {"samples": int(len(y)), "positives": int(y.sum()), "parties": int(len(set(groups))), "folds": folds,
               "auc": round(float(roc_auc_score(y, oof)), 4) if len(set(y)) > 1 else None,
               "precision_at_0.5": round(tp / (tp + fp), 4) if tp + fp else None, "recall_at_0.5": round(tp / (tp + fn), 4) if tp + fn else None,
               "threshold": round(float(threshold), 4), "precision_at_threshold": at["precision"], "recall_at_threshold": at["recall"],
               "threshold_validation_positives": at["positives"], "threshold_validation_negatives": at["negatives"],
               "threshold_min_positives": MIN_THRESHOLD_POSITIVES,
               "threshold_precision_kind": "empirical-out-of-fold-list-labels"}
    return {"scores": oof.tolist(), "threshold": float(threshold), "metrics": metrics}


def candidates(samples: list[dict], scores: list[float], threshold: float, *, min_sites: int = 2, limit: int = 500,
               own: set[str] | frozenset[str] = frozenset()) -> list[dict]:
    """Unlisted addresses scored (out of fold) at or above the threshold, with behavioural evidence from this Mac: seen as a
    third party (not the same company as the page, learner.js ENTITIES) on `min_sites` sites, and not one of the owner's
    own sites (`own`, own_sites: the owner's session there, learner.js ownSite). Also,
    without a score: addresses that still go out in request types a type-limited list does not cover, where EasyPrivacy
    holds the very filter the learned rule will be (sample["type_gap"], build_dataset, abp.Matcher.covering); that
    filter, not the model, is the evidence for them. A type-wide block (beacons: every third-party ping) or a scoped
    filter never is: those hosts are held (sample["gap_held"]). Each proposal is the exact host the evidence was joined on, never the whole party: a
    sibling host may serve the same path."""
    exempt = never_learn()
    picked = []
    for s, score in zip(samples, scores):
        if s["cut"] or s["path"] in ("/", "") or s["party"] in exempt or s["party"] in own or s.get("evidence", 0) <= 0:
            continue
        if s.get("third_party_sites", s["party_sites"]) < (1 if s.get("type_gap") else min_sites):
            continue
        if s.get("type_gap"):
            picked += [{**s, "score": float(score), "address": f"{host}{s['path']}"}
                       for host, sites in sorted(s["gap_hosts"].items()) if sites >= min_sites]
        elif score >= threshold and s["label"] == 0 and not s["blocked"]:
            picked.append({**s, "score": float(score), "address": f"{s['party']}{s['path']}"})
    picked.sort(key=lambda s: (-s["score"], s["party"], s["path"], s["address"]))
    return picked[:limit]


CONTENT_TYPES = ("script", "stylesheet", "font", "media", "sub_frame", "object")


def write(db, fn, *, attempts: int = 8, wait: float = 15.0):
    """Run `fn(db)` in one short transaction, retrying while another job holds the store's write lock (the label
    history and backtests write long transactions); gives up after `attempts`."""
    for attempt in range(attempts):
        try:
            with db:
                return fn(db)
        except sqlite3.OperationalError as error:
            if "locked" not in str(error) and "busy" not in str(error) or attempt == attempts - 1:
                raise
            print(f"learning store busy; retrying in {wait:g} s", flush=True)
            time.sleep(wait)


def tier_for(sample: dict) -> str:
    """T2 (block) for a party that receives beacons and pixels; T1 (cookies stripped only) for one pages load content from.
    A list-named collection endpoint (type_gap) is T2 whatever else its party serves: the rule covers that path only."""
    if sample.get("type_gap"):
        return "T2"
    total = sum(sample["types"].values()) or 1
    return "T1" if sum(sample["types"].get(t, 0) for t in CONTENT_TYPES) / total > 0.1 else "T2"


def record(db, picked: list[dict], metrics: dict, *, version: str, dry_run: bool = False) -> dict:
    """Tonight's predictions go to the store (the store-side shadow); `publish` decides what reaches the feeds."""
    entries = [s.get("address") or f"{s['party']}{s['path']}" for s in picked]
    report = {"model": MODEL, "version": version, "metrics": metrics, "entries": [
        {"address": e, "score": round(s["score"], 4), "sites": s["party_sites"], "tier": tier_for(s)} for e, s in zip(entries, picked)]}
    if dry_run:
        return report
    now, day = time.time(), store.today()
    numbers = [(day, name, float(value)) for name, value in (
        ("browser_classifier_auc", metrics.get("auc")), ("browser_classifier_precision", metrics.get("precision_at_threshold")),
        ("browser_classifier_recall", metrics.get("recall_at_threshold")), ("browser_classifier_samples", metrics["samples"]),
        ("browser_classifier_candidates", len(entries))) if value is not None]
    rows = [(MODEL, version, e, s["score"], tier_for(s), json.dumps({"party_sites": s["party_sites"]}), now) for e, s in zip(entries, picked)]
    write(db, lambda c: (c.executemany("INSERT OR REPLACE INTO predictions(model, version, host, score, tier, reasons, created) VALUES(?,?,?,?,?,?,?)", rows),
                         c.executemany("INSERT OR REPLACE INTO metrics(day, name, value) VALUES(?,?,?)", numbers)))
    reports = store.learn_dir() / "reports"
    reports.mkdir(parents=True, exist_ok=True, mode=0o700)
    (reports / f"browser-classifier-{store.today()}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


# ---- store-side shadow gate and publication (standard library: runs in the nightly's own Python) -------------------------

GATE_DAYS = 7          # an address is published only after this many nights as a prediction
STALE_NIGHTS = 14      # and is dropped when it has not been predicted for this long
BREAKAGE = ("allow", "undo", "pause", "relax", "exception", "reload_after_block")


def _day(version: str) -> datetime.date:
    return datetime.date(int(version[:4]), int(version[4:6]), int(version[6:8]))


def feed_entries(tier: str) -> list[str]:
    file = store.feeds_dir() / f"learned-browser-{tier}.txt"
    if not file.exists():
        return []
    return [line.strip() for line in file.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]


def publish(db, *, today: datetime.date | None = None, gate_days: int = GATE_DAYS) -> dict:
    """Write learned-browser-T1/T2 from the predictions that passed the shadow gate: predicted for `gate_days` nights or
    more, predicted within the last STALE_NIGHTS, and no breakage feedback on the party since it was first predicted.
    Records each entry that joins or leaves a feed in the promotions table. In the browser every entry starts in shadow
    again (browser/core/tiers.js)."""
    today = today or datetime.date.today()
    seen: dict[str, dict] = {}
    for version, host, tier in db.execute("SELECT version, host, tier FROM predictions WHERE model=? ORDER BY version", (MODEL,)):
        try:
            day = _day(version)
        except ValueError:
            continue
        if day > today:
            continue  # a future/misdated record is not a completed validation night
        e = seen.setdefault(host, {"first": day, "last": day, "tier": tier, "days": set()})
        e["first"], e["last"], e["tier"] = min(e["first"], day), max(e["last"], day), tier
        e["days"].add(day)
    marks = "?" * len(BREAKAGE)
    broke = db.execute(f"SELECT ts, host FROM feedback WHERE layer='browser' AND signal IN ({','.join(marks)})", BREAKAGE).fetchall()
    publishable = {"T1": [], "T2": []}
    held = dropped_broken = stale = 0
    for entry, e in sorted(seen.items()):
        party = entry.split("/", 1)[0]
        since = time.mktime(e["first"].timetuple())
        if any(ts >= since and (h == party or h.endswith("." + party) or party.endswith("." + h)) for ts, h in broke):
            dropped_broken += 1
            continue
        if (today - e["last"]).days > STALE_NIGHTS:
            stale += 1
            continue
        if len(e["days"]) < gate_days:
            held += 1
            continue
        publishable["T2" if e["tier"] == "T2" else "T1"].append(entry)
    before = {tier: set(feed_entries(tier)) for tier in ("T1", "T2")}
    now = time.time()
    rows = []
    for tier in ("T1", "T2"):
        store.write_feed("browser", tier, publishable[tier], model=MODEL,
                         why=f"store shadow gate: predicted {gate_days}+ nights, no breakage feedback")
        for entry in sorted(set(publishable[tier]) - before[tier]):
            rows.append((now, entry, "browser", tier, "promote", MODEL, f"predicted for {gate_days}+ nights with no breakage feedback"))
        for entry in sorted(before[tier] - set(publishable[tier])):
            rows.append((now, entry, "browser", tier, "demote", MODEL, "breakage feedback or no longer predicted"))
    if rows:
        write(db, lambda c: c.executemany("INSERT INTO promotions(ts, host, layer, tier, action, model, why) VALUES(?,?,?,?,?,?,?)", rows))
    return {"T1": len(publishable["T1"]), "T2": len(publishable["T2"]), "held": held, "broken": dropped_broken, "stale": stale,
            "changes": len(rows)}


# ---- daily telemetry rollup (standard library) -------------------------------------------------------------------------

def rollup(db, days: int = 2, *, today: datetime.date | None = None) -> dict:
    """Daily `browser.*` numbers in the metrics table from the companion's telemetry, one row per local day and name.
    The Mac dashboard reads browser.learned_trackers, browser.consent_rejected, browser.consent_verified,
    browser.email_links_direct and browser.email_trackers_stopped."""
    today = today or datetime.date.today()
    out = {}
    for back in range(days):
        day = (today - datetime.timedelta(days=back)).isoformat()
        m = defaultdict(float)
        sites, parties = set(), set()
        reported = False
        for actor, host, count, blocked, features in db.execute(
                "SELECT actor, host, count, blocked, features FROM observations WHERE layer='browser' AND day=?", (day,)).fetchall():
            reported = True
            f = json.loads(features or "{}")
            if host == COMPANION_HOST:
                # The companion's own snapshot: how many learned decisions it holds in each state (largest that day).
                for state in ("shadow", "active", "demoted", "undone"):
                    m[f"browser.learned_{state}"] = max(m[f"browser.learned_{state}"], float(f.get(f"decisions_{state}_max") or 0))
                continue
            email = f.get("email") or {}
            m["browser.email_links_direct"] += email.get("direct", 0)
            m["browser.email_trackers_stopped"] += email.get("stopped", 0)
            m["browser.email_opened_anyway"] += email.get("opened", 0)
            if email:
                continue
            consent = f.get("consent") or {}
            m["browser.consent_rejected"] += consent.get("rejected", 0)
            m["browser.consent_verified"] += consent.get("stored_rejected", 0) + consent.get("stored_accept_fixed", 0)
            m["browser.consent_fixed"] += consent.get("stored_accept_fixed", 0)
            if actor != host:
                sites.add(actor)
                parties.add(host)
                m["browser.requests"] += count
                m["browser.blocked"] += blocked
        if not reported:
            # No telemetry that day (extension not loaded, learning off, guard away): write nothing, so the dashboard
            # says "not reported" instead of showing zeros.
            continue
        m["browser.sites"], m["browser.third_parties"] = len(sites), len(parties)
        # Acting learned decisions are the learned trackers the dashboard shows.
        m["browser.learned_trackers"] = m["browser.learned_active"]
        for signal, n in db.execute("SELECT signal, count(*) FROM feedback WHERE layer='browser' AND date(ts, 'unixepoch', 'localtime')=? "
                                    "GROUP BY signal", (day,)):
            m[f"browser.feedback_{signal}"] = n
        values = [(day, k, float(v)) for k, v in sorted(m.items())]
        write(db, lambda c: c.executemany("INSERT OR REPLACE INTO metrics(day, name, value) VALUES(?,?,?)", values))
        out[day] = dict(m)
    return out


def default_easyprivacy() -> Path:
    return Path("~/Library/Application Support/Egress Guard/data/browser-filters/easyprivacy.txt").expanduser()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="learn.browser_classifier", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=["dataset", "train", "publish", "rollup"],
                    help="train records predictions (needs scikit-learn); publish applies the shadow gate and writes the feeds; "
                         "rollup writes the daily browser.* metrics")
    ap.add_argument("--batches", nargs="*", type=Path, default=[], help="extra /learn batch files (one JSON batch per line)")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--easyprivacy", type=Path, default=default_easyprivacy())
    ap.add_argument("--precision", type=float, default=0.95)
    ap.add_argument("--min-samples", type=int, default=200, help="train only with at least this many samples")
    ap.add_argument("--min-positives", type=int, default=30)
    ap.add_argument("--gate-days", type=int, default=GATE_DAYS)
    ap.add_argument("--dry-run", action="store_true", help="report, but write no predictions or metrics")
    args = ap.parse_args(argv)

    db = store.connect()
    if args.command == "rollup":
        for day, m in rollup(db).items():
            print(f"{day}: " + ", ".join(f"{k.split('.', 1)[1]} {v:g}" for k, v in sorted(m.items()) if v))
        return 0
    if args.command == "publish":
        print("published:", json.dumps(publish(db, gate_days=args.gate_days)))
        return 0
    # Batch files kept next to the store (a training crawl, tests/browser/telemetry-crawl.mjs) count as extra data.
    kept = sorted((store.learn_dir() / "browser-batches").glob("*.jsonl"))
    rows = read_rows(db, args.days, [*kept, *args.batches])
    matcher = abp.Matcher.from_file(args.easyprivacy) if args.easyprivacy.exists() else None
    samples = build_dataset(rows, matcher)
    positives = sum(s["label"] for s in samples)
    print(f"{len(rows)} observation rows -> {len(samples)} addresses, {positives} list-labelled"
          f"{'' if matcher else ' (no EasyPrivacy file: browser blocks only)'}")
    if args.command == "dataset":
        return 0
    if len(samples) < args.min_samples or positives < args.min_positives or positives == len(samples):
        print(f"not enough data to train (need {args.min_samples} addresses and {args.min_positives} labelled); no predictions tonight")
        return 0
    result = train(samples, precision=args.precision)
    print("metrics:", json.dumps(result["metrics"]))
    picked = candidates(samples, result["scores"], result["threshold"], own=own_sites(rows))
    report = record(db, picked, result["metrics"], version=time.strftime("%Y%m%d"), dry_run=args.dry_run)
    print(f"{len(picked)} unlisted addresses at or above {result['threshold']:.3f}{' (dry run)' if args.dry_run else ' recorded as predictions'}")
    for e in report["entries"][:20]:
        print(f"  {e['score']:.3f}  {e['tier']}  {e['address']}  ({e['sites']} sites)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
