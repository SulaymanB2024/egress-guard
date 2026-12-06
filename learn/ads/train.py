#!/usr/bin/env python3
"""Fit a small local model. No online APIs/dependencies or downloaded weights.

Weak labels may TRAIN and compare candidates, not authorize a release. Whole
registrable domains are isolated between train, dev (model/threshold selection)
and test (read once). Review labels must come from a human, not a model. Raw DOM,
page text, URLs, screenshots and weights are never added to source control.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
from collections import Counter

FEATURES = ("disclosureText", "disclosureGenerated", "disclosureAsset", "slotMarker", "adFrame", "adClick", "adResource", "externalFrame", "iabSize", "peerCard", "media", "link", "shortText", "emptyBox")
MIN_POSITIVES = 59
MIN_SITES = 3


def require_local_output(path: Path):
    root = Path(__file__).resolve().parents[2]
    target = path.resolve()
    if target.is_relative_to(root) and not any(part in ("local-data", ".cache") for part in target.relative_to(root).parts):
        raise ValueError("Write corpus/model/feed data outside tracked source (prefer local application data)")


def atomic_json(path: Path, value):
    require_local_output(path)

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf8") as out:
        json.dump(value, out, indent=2, allow_nan=False, sort_keys=True)
        out.write("\n")
    os.replace(tmp, path)


def read_rows(paths):
    rows, ids = [], set()
    for path in paths:
        with Path(path).open(encoding="utf8") as src:
            for line in src:
                if not line.strip():
                    continue
                r = json.loads(line)
                if (not isinstance(r, dict) or not isinstance(r.get("id"), str) or r["id"] in ids or
                    not isinstance(r.get("group"), str) or not r["group"] or r.get("kind") not in ("public", "fixture") or
                    not isinstance(r.get("f"), dict) or not set(FEATURES).issubset(r["f"]) or
                    any(type(r["f"][k]) not in (bool, int) or r["f"][k] not in (0, 1) for k in FEATURES) or r.get("weak") not in (None, 0, 1)):
                    raise ValueError("invalid or duplicate candidate row")
                rows.append(r)
                ids.add(r["id"])
    return rows


def load_reviews(paths, rows):
    """Explicit local operator reviews; absence/uncertainty is not a negative.

    The review file is deliberately separate from crawler-produced weak labels.
    An operator must inspect the rendered card, not just its feature values.
    """
    allowed = {r["id"] for r in rows if r["kind"] == "public"}
    reviewed = {}
    for path in paths:
        for line in Path(path).read_text(encoding="utf8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if (r.get("id") not in allowed or r.get("source") != "human-reviewed-render" or
                r.get("label") not in ("ad", "content", "uncertain") or r["id"] in reviewed):
                raise ValueError("review IDs must be distinct public candidates, explicitly human-reviewed")
            reviewed[r["id"]] = {"ad": 1, "content": 0, "uncertain": None}[r["label"]]
    return reviewed


def split_sites(rows):
    names = sorted({r["group"] for r in rows}, key=lambda s: hashlib.sha256(("adlearn-site-v1/" + s).encode()).digest())
    if len(names) < 5:
        raise ValueError("need at least five distinct sites for a true grouped split")
    n_dev = max(1, len(names) // 5)
    n_test = min(max(3, len(names) // 5), len(names) - n_dev - 3)
    return {"test": names[:n_test], "dev": names[n_test:n_test+n_dev], "train": names[n_test+n_dev:]}


def vector(f):
    return [int(f[k]) for k in FEATURES]


def sigmoid(z):
    return 1 / (1 + math.exp(-max(-60, min(60, z))))


def heuristic(f):
    disclosure = any(f[k] for k in FEATURES[:3])
    supply = any(f[k] for k in ("adFrame", "adClick", "adResource"))
    if disclosure and supply or f["slotMarker"] and (f["adFrame"] or f["adClick"]) or f["slotMarker"] and disclosure and f["emptyBox"] and not (f["link"] or f["media"] or f["externalFrame"]):
        return .99
    if disclosure and f["slotMarker"] and f["link"] and f["media"]:
        return .90
    if disclosure and f["peerCard"] and f["link"]:
        return .82
    if f["slotMarker"] and (f["iabSize"] or f["adResource"]):
        return .8
    if supply and f["iabSize"]:
        return .72
    return .1


def fit_logistic(rows, regularization):
    # Exact duplicated binary vectors can be aggregated before optimization.
    # Inverse class weighting prevents the protected-control count (or many
    # repeated ads from one publisher) from dominating the small corpus.
    counts = Counter((r["group"], r["weak"], tuple(vector(r["f"]))) for r in rows if r["weak"] is not None)
    site_class = Counter()
    for (group, y, _), n in counts.items():
        site_class[group, y] += n
    classes = {y: sum(1 for (_, c) in site_class if c == y) for y in (0, 1)}
    if not all(classes.values()):
        raise ValueError("training fold needs both weak-positive and control labels")
    weighted = [(x, y, n / site_class[group, y] / classes[y] / 2) for (group, y, x), n in counts.items()]
    w = [0.] * len(FEATURES)
    bias = 0.
    for step in range(450):
        grad = [regularization * x for x in w]
        gb = 0.
        for x, y, weight in weighted:
            error = (sigmoid(bias + sum(v * a for v, a in zip(w, x))) - y) * weight
            gb += error
            for i, a in enumerate(x):
                if a:
                    grad[i] += error
        lr = .8 / math.sqrt(1 + step / 70)
        w = [v - lr * g for v, g in zip(w, grad)]
        bias -= lr * gb
    return {"schema": 1, "kind": "logistic", "features": list(FEATURES), "weights": w, "intercept": bias, "regularization": regularization}


def score(model, row):
    f = row["f"]
    return heuristic(f) if model["kind"] == "heuristic" else sigmoid(model["intercept"] + sum(a * b for a, b in zip(vector(f), model["weights"])))


def metrics(rows, model, threshold, labels=None, guarded=False):
    """Known positives/negatives only, plus full prediction/unknown counts.

    Guarded predictions are the potential hide actions. Unguarded predictions
    are discovery in shadow, including rows without a stable selector.
    """
    tp = fp = fn = tn = unknown = predictions = 0
    positive_sites = set()
    for r in rows:
        y = labels.get(r["id"]) if labels is not None else r["weak"]
        selected = score(model, r) >= threshold and (not guarded or r.get("guard") is True)
        if selected:
            predictions += 1
            if y is None:
                unknown += 1
            elif y == 1:
                tp += 1
                positive_sites.add(r["group"])
            else:
                fp += 1
        elif y == 1:
            fn += 1
        elif y == 0:
            tn += 1
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "unknownPredictions": unknown, "predictions": predictions,
            "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None,
            "positiveSites": len(positive_sites), "zeroErrorLower95": .05 ** (1 / tp) if tp and not fp else None}


def choose_threshold(rows, model):
    # Dev-only weak-label ranking; a threshold is not a calibrated probability.
    # Unknown predictions don't count as success. Pick highest recall among
    # >=95% weak agreement with at least two positives when possible.
    options = []
    for t in (.70, .75, .80, .82, .85, .90, .95, .98):
        m = metrics(rows, model, t)
        if m["tp"] >= 2 and m["precision"] is not None and m["precision"] >= .95:
            options.append((m["tp"], -m["unknownPredictions"], t, m))
    if options:
        _, _, t, m = max(options, key=lambda x: x[:3])
        return t, m, True
    t = .9
    return t, metrics(rows, model, t), False


def novel_review_metrics(rows, model, reviews):
    """Standard residual predictions only, distinct stable candidate families.

    This is novelty relative to the supported native EasyList reference, not a
    claim about unmeasured extended selectors or all upstream lists. A repeated
    class/shape on repeated visits cannot inflate the qualification count.
    """
    groups = {}
    for r in rows:
        if (r["kind"] != "public" or r.get("arm") != "standard" or r.get("listMatch") is not False or
                r.get("referenceMeasured") is not True or r.get("guard") is not True or
                score(model, r) < model["threshold"]):
            continue
        b = r.get("b") or {}
        anchor = r.get("selector") or (tuple(vector(r["f"])), b.get("w"), b.get("h"))
        key = (r["group"], r.get("host"), r.get("page"), anchor)
        groups.setdefault(key, []).append(reviews.get(r["id"]))
    tp = fp = unknown = 0
    sites = set()
    for key, labels in groups.items():
        if 0 in labels:
            fp += 1
        elif None in labels:
            unknown += 1
        elif labels and all(y == 1 for y in labels):
            tp += 1
            sites.add(key[0])
    return {"tp": tp, "fp": fp, "unknownPredictions": unknown, "predictions": len(groups), "positiveSites": len(sites),
            "precision": tp / (tp + fp) if tp + fp else None, "zeroErrorLower95": .05 ** (1 / tp) if tp and not fp else None}


def fit(rows, reviews=None, observations=None):
    if not rows:
        raise ValueError("no candidate rows")
    kinds = {r["kind"] for r in rows}
    if len(kinds) != 1:
        raise ValueError("fixture and real evidence must remain separate")
    splits = split_sites(rows)
    grouped = {k: [r for r in rows if r["group"] in set(v)] for k, v in splits.items()}
    models = [{"schema": 1, "kind": "heuristic", "features": list(FEATURES)}]
    models += [fit_logistic(grouped["train"], lam) for lam in (.005, .03, .12)]
    comparison = []
    for m in models:
        t, dev, meets = choose_threshold(grouped["dev"], m)
        comparison.append({"model": m, "threshold": t, "dev": dev, "meetsWeakTarget": meets})
    best = max(comparison, key=lambda c: (c["meetsWeakTarget"], c["dev"]["tp"], -(c["dev"]["fp"]), -c["dev"]["unknownPredictions"], c["dev"]["precision"] or 0))
    model = {**best["model"], "threshold": best["threshold"]}
    forbidden = set(splits["train"]) | set(splits["dev"])
    external = [r for r in (observations or []) if r["kind"] == "public" and r["group"] not in forbidden]
    # Model/threshold already sealed above. Future observations on reserved or
    # completely unseen domains may supply independent review evidence; fit/dev
    # rows can never become reviewed test positives by relabeling them.
    if len({r["id"] for r in [*rows, *external]}) != len(rows) + len(external):
        raise ValueError("external holdout must contain fresh observation IDs")
    qualification_rows = external if external else grouped["test"]
    human_all = metrics(qualification_rows, model, model["threshold"], reviews or {}, guarded=True)
    human = novel_review_metrics(qualification_rows, model, reviews or {})
    qualified = (kinds == {"public"} and human["fp"] == 0 and human["unknownPredictions"] == 0 and human["tp"] >= MIN_POSITIVES and human["positiveSites"] >= MIN_SITES)
    # This metadata stays local. Model qualification is recomputed by the policy
    # from a complete, separate human-review corpus rather than supplied claims.
    report = {"schema": 1, "kind": next(iter(kinds)), "splits": splits, "sizes": {k: len(v) for k, v in grouped.items()},
              "comparison": [{"model": c["model"], "kind": c["model"]["kind"], "regularization": c["model"].get("regularization"), "threshold": c["threshold"], "dev": c["dev"], "meetsWeakTarget": c["meetsWeakTarget"]} for c in comparison],
              "chosen": model, "testWeak": metrics(grouped["test"], model, model["threshold"]),
              "testGuardedWeak": metrics(grouped["test"], model, model["threshold"], guarded=True), "testHuman": human, "testHumanAllGuarded": human_all, "humanHoldout": "fresh-observations" if external else "original-test",
              "externalHoldout": {"rows":len(external), "sites":len({r["group"] for r in external}), "weak":metrics(external, model, model["threshold"]), "guardedWeak":metrics(external, model, model["threshold"],guarded=True)} if external else None,
              "humanReviewCount": len(reviews or {}), "qualified": qualified, "provenance": "weak labels for fit/dev; independent human holdout for qualification"}
    return model, report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data", type=Path, action="append", required=True)
    p.add_argument("--reviews", type=Path, action="append", default=[])
    p.add_argument("--observations", type=Path, action="append", default=[], help="Fresh shadow/trial data; unseen groups are evaluated only, not fit")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    rows = read_rows(args.data)
    extra = read_rows(args.observations) if args.observations else []
    model, report = fit(rows, load_reviews(args.reviews, rows+extra), extra)
    atomic_json(args.out / "model.json", model)
    atomic_json(args.out / "evaluation.json", report)
    print(f"{report['kind']}: {len(rows)} candidates, sites={ {k:len(v) for k,v in report['splits'].items()} }, chosen={model['kind']} @ {model['threshold']:.2f}")
    print("held-out weak:", json.dumps(report["testWeak"], sort_keys=True))
    print("held-out independent human:", json.dumps(report["testHuman"], sort_keys=True), "qualified:", report["qualified"])


if __name__ == "__main__":
    main()
