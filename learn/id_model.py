"""Learned identifier detector: train on differential-crawl labels, compare with the runtime's rules, write the model.

    uv run --project learn/browser python -m learn.id_model [--runs DIR] [--write] [--report FILE]

Data: every run of learn/idcrawl/crawl.mjs under <learn dir>/idcrawl/*/tokens.jsonl. A row is one value one request
carried (a query parameter, a cookie, a body field), labelled by behaviour: `persistent` (the same on a revisit in one
profile, different in another profile) is an identifier; `constant` (the same in both profiles) and `ephemeral` (a new
value on every load) are not; `near` and `unlabelled` are left out. Values are never stored, only their features
(browser/core/id-model.js `features`, the function the companion runs) and a keyed hash.

Evaluation: out-of-fold scores with folds grouped by the receiving party, so a party's own key names never help score
it. The baseline is the runtime's current rule (`heur`: browser/core/learner.js identifierLike with its key-name list).
The model is a standardised logistic regression (SST-Guard, Jazlan et al. 2026, uses one per value surface; one model
with surface features is enough here and costs a dot product). A boosted-tree model is scored alongside as a ceiling
check only. The threshold is the out-of-fold score with the best F1; its precision is reported with a 95% Wilson lower
bound over distinct receiving parties' values.

--write puts the fitted weights into browser/core/id-model.js between the <model> markers.
"""
from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL_JS = ROOT / "browser" / "core" / "id-model.js"
POSITIVE, NEGATIVE = {"persistent"}, {"constant", "ephemeral"}
MIN_LEN = 10   # browser/core/learner.js ID_FLOOR: shorter values never count, so they are not scored


def learn_dir() -> Path:
    return Path(os.environ.get("EGRESS_GUARD_LEARN_DIR", Path.home() / "Library/Application Support/egress-guard/learn"))


def feature_names() -> list[str]:
    """FEATURES from id-model.js, read without running JavaScript: node prints it."""
    import subprocess
    out = subprocess.run(["node", "-e", f"process.stdout.write(JSON.stringify(require({json.dumps(str(MODEL_JS))}).FEATURES))"],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def read_runs(runs_dir: Path, names: list[str]) -> tuple[list[dict], dict]:
    """Labelled rows from every run whose features match the current FEATURES; one row per (run, page, host, surface,
    key, value hash)."""
    rows, info = [], {"runs": [], "skipped": []}
    for run in sorted(p for p in runs_dir.glob("*/") if (p / "tokens.jsonl").exists()):
        meta = json.loads((run / "run.json").read_text()) if (run / "run.json").exists() else {}
        if meta.get("features") != names:
            info["skipped"].append(run.name)
            continue
        seen = set()
        n = 0
        for line in (run / "tokens.jsonl").read_text().splitlines():
            r = json.loads(line)
            if r["kind"] not in POSITIVE | NEGATIVE or r.get("len", MIN_LEN) < MIN_LEN:
                continue
            k = (r["site"], r["page"], r["host"], r["surface"], r["key"], r["h"])
            if k in seen:
                continue
            seen.add(k)
            r["run"], r["y"] = run.name, int(r["kind"] in POSITIVE)
            rows.append(r)
            n += 1
        info["runs"].append({"run": run.name, "rows": n})
    return rows, info


def wilson_lower(k: int, n: int, z: float = 1.96) -> float | None:
    if n == 0:
        return None
    p = k / n
    return (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n)


def prf(pred, y) -> dict:
    tp = sum(1 for a, b in zip(pred, y) if a and b)
    fp = sum(1 for a, b in zip(pred, y) if a and not b)
    fn = sum(1 for a, b in zip(pred, y) if not a and b)
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4) if p is not None else None,
            "recall": round(r, 4) if r is not None else None, "f1": round(f1, 4),
            "precision_lower95": round(wilson_lower(tp, tp + fp), 4) if tp + fp else None}


def make_lr(C: float):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    return make_pipeline(StandardScaler(), LogisticRegression(C=C, class_weight="balanced", max_iter=2000))


def out_of_fold(make, X, y, groups, folds=5):
    import numpy as np
    from sklearn.model_selection import GroupKFold
    oof = np.zeros(len(y))
    for tr, te in GroupKFold(n_splits=min(folds, len(set(groups)))).split(X, y, groups):
        if len(set(y[tr])) < 2:
            oof[te] = 0.5
            continue
        oof[te] = make().fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
    return oof


def best_f1_threshold(scores, y) -> float:
    order = sorted(zip(scores, y), key=lambda t: -t[0])
    pos = sum(y)
    best, best_t, tp = -1.0, 1.01, 0
    for i, (s, label) in enumerate(order, 1):
        tp += label
        if i < len(order) and order[i][0] == s:
            continue
        p, r = tp / i, tp / pos if pos else 0
        f1 = 2 * p * r / (p + r) if p + r else 0
        if f1 > best:
            best, best_t = f1, s
    return float(best_t)


def evaluate(rows: list[dict]) -> dict:
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import average_precision_score, roc_auc_score

    X = np.array([r["f"] for r in rows], dtype=float)
    y = np.array([r["y"] for r in rows], dtype=int)
    groups = np.array([r["party"] for r in rows])
    heur = [bool(r["heur"]) for r in rows]
    result = {"rows": len(rows), "positives": int(y.sum()), "parties": len(set(groups)),
              "kinds": dict(Counter(r["kind"] for r in rows)), "baseline_heuristic": prf(heur, y.tolist())}
    best = None
    for C in (0.03, 0.1, 0.3, 1.0, 3.0):
        oof = out_of_fold(lambda: make_lr(C), X, y, groups)
        ap = average_precision_score(y, oof)
        if best is None or ap > best["pr_auc"]:
            best = {"C": C, "pr_auc": ap, "oof": oof}
    oof = best["oof"]
    t = best_f1_threshold(oof.tolist(), y.tolist())
    result["model"] = {"kind": "logistic-regression", "C": best["C"], "roc_auc": round(float(roc_auc_score(y, oof)), 4),
                       "pr_auc": round(float(best["pr_auc"]), 4), "threshold": round(t, 4), "at_threshold": prf((oof >= t).tolist(), y.tolist())}
    # Same precision as the rule: how much recall does the model keep there?
    hp = result["baseline_heuristic"]["precision"] or 0
    order = sorted(zip(oof.tolist(), y.tolist()), key=lambda s: -s[0])
    tp = 0
    at_rule = None
    for i, (s, label) in enumerate(order, 1):
        tp += label
        if tp / i >= hp:
            at_rule = {"threshold": round(s, 4), "recall": round(tp / max(1, y.sum()), 4), "precision": round(tp / i, 4)}
    result["model"]["at_rule_precision"] = at_rule
    # The model as a veto only: the rule must say identifier and the model must agree.
    result["rule_and_model"] = prf([h and o >= t for h, o in zip(heur, oof.tolist())], y.tolist())
    trees = out_of_fold(lambda: HistGradientBoostingClassifier(max_iter=200, max_leaf_nodes=15, class_weight="balanced", random_state=7), X, y, groups)
    result["trees_ceiling"] = {"roc_auc": round(float(roc_auc_score(y, trees)), 4), "pr_auc": round(float(average_precision_score(y, trees)), 4)}
    # Slices: surface, third party, and the rule's own errors.
    slices = {}
    for name, keep in [("query", lambda r: r["surface"] == "query"), ("cookie", lambda r: r["surface"] == "cookie"),
                       ("body", lambda r: r["surface"] == "body"), ("third_party", lambda r: r["third"])]:
        idx = [i for i, r in enumerate(rows) if keep(r)]
        if not idx:
            continue
        yy = [int(y[i]) for i in idx]
        slices[name] = {"rows": len(idx), "positives": sum(yy), "heuristic": prf([heur[i] for i in idx], yy),
                        "model": prf([bool(oof[i] >= t) for i in idx], yy), "rule_and_model": prf([heur[i] and bool(oof[i] >= t) for i in idx], yy)}
    result["slices"] = slices
    fixed = [r["key"] for i, r in enumerate(rows) if heur[i] and not r["y"] and oof[i] < t]
    missed = [r["key"] for i, r in enumerate(rows) if not heur[i] and r["y"] and oof[i] >= t]
    broke = [r["key"] for i, r in enumerate(rows) if not heur[i] and not r["y"] and oof[i] >= t]
    result["examples"] = {"rule_false_positives_the_model_drops": Counter(fixed).most_common(25),
                          "identifiers_the_rule_missed_and_the_model_finds": Counter(missed).most_common(25),
                          "new_false_positives_from_the_model": Counter(broke).most_common(25)}
    result["_oof"] = oof
    return result


def fit(rows: list[dict], C: float, threshold: float, names: list[str], info: dict, metrics: dict) -> dict:
    import numpy as np
    X = np.array([r["f"] for r in rows], dtype=float)
    y = np.array([r["y"] for r in rows], dtype=int)
    pipe = make_lr(C).fit(X, y)
    scaler, lr = pipe.steps[0][1], pipe.steps[1][1]
    scale = [float(s) if s > 0 else 1.0 for s in scaler.scale_]
    return {"version": datetime.date.today().strftime("%Y%m%d"), "features": names,
            "mean": [round(float(m), 6) for m in scaler.mean_], "scale": [round(s, 6) for s in scale],
            "weights": [round(float(w), 6) for w in lr.coef_[0]], "bias": round(float(lr.intercept_[0]), 6),
            "threshold": round(threshold, 4),
            "trained_on": {"runs": [r["run"] for r in info["runs"]], "rows": len(rows), "positives": int(y.sum())},
            "oof": {k: metrics["model"][k] for k in ("roc_auc", "pr_auc")} | {"f1": metrics["model"]["at_threshold"]["f1"],
                    "precision": metrics["model"]["at_threshold"]["precision"], "recall": metrics["model"]["at_threshold"]["recall"]}}


def write_model(model: dict, path: Path = MODEL_JS) -> None:
    text = path.read_text()
    body = json.dumps(model, separators=(",", ":"))
    new, n = re.subn(r"(// <model>[^\n]*\n).*?(\n\s*// </model>)", lambda m: f"{m.group(1)}  const MODEL = {body};{m.group(2)}", text, flags=re.S)
    if n != 1:
        raise SystemExit("id-model.js: <model> markers not found")
    path.write_text(new)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=None, help="directory of crawl runs (default <learn dir>/idcrawl)")
    ap.add_argument("--write", action="store_true", help="write the fitted model into browser/core/id-model.js")
    ap.add_argument("--report", type=Path, default=None, help="also save the evaluation as JSON here")
    a = ap.parse_args(argv)
    names = feature_names()
    rows, info = read_runs(a.runs or learn_dir() / "idcrawl", names)
    if not rows or sum(r["y"] for r in rows) < 20:
        print(f"not enough labelled rows: {len(rows)} rows, {sum(r['y'] for r in rows)} identifiers; runs {info}")
        return 1
    metrics = evaluate(rows)
    oof = metrics.pop("_oof")
    report = {"date": datetime.date.today().isoformat(), "data": info, **metrics}
    print(json.dumps(report, indent=1))
    if a.report:
        a.report.write_text(json.dumps(report, indent=1))
    if a.write:
        model = fit(rows, metrics["model"]["C"], metrics["model"]["threshold"], names, info, metrics)
        write_model(model)
        print(f"wrote {MODEL_JS} (threshold {model['threshold']}, {model['trained_on']['rows']} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
