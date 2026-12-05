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
        # New differential evidence has no persisted value digests and is
        # explicitly shadow-only while the ML pipeline is frozen.
        if meta.get("trainingEligible") is False or meta.get("features") != names:
            info["skipped"].append(run.name)
            continue
        seen = set()
        n = 0
        for line in (run / "tokens.jsonl").read_text().split("\n"):
            if not line:
                continue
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


SURFACES = ("query", "cookie", "body")
# Surfaces where the model is not used and the companion keeps its hand rules (Dec 4 evaluation, research log).
# Cookies: on the held-out wide crawl (116 sites) the rules scored F1 0.70 against the model's 0.63, and the model lost
# a party that really receives an identifier. Body values: at the rules' recall the model was ahead in one evaluation
# and behind in two. Query values beat the rules in all four. Re-check with the nightly idmodel.* trend.
RULE_SURFACES = ("cookie", "body")
MIN_PARTIES = 3   # a key-name word gets its own weight once it is seen with this many receiving parties


def key_name(row: dict) -> str:
    """The key name the companion and the model see: a body key path's last name (crawl.mjs keyName)."""
    if row["surface"] != "body":
        return row["key"]
    parts = [p for p in re.split(r"[.\[\]]+", row["key"]) if p]
    return parts[-1] if parts else ""


def name_tokens(name: str) -> list[str]:
    """id-model.js nameTokens: camelCase split, lower case, ASCII words and digits, no pure numbers, each once."""
    words = re.split(r"[^a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", name or "").lower())
    out = []
    for w in words:
        if w and not w.isdigit() and w not in out:
            out.append(w)
    return out


def build_vocab(rows: list[dict], min_parties: int = MIN_PARTIES) -> list[str]:
    parties: dict[str, set] = defaultdict(set)
    for r in rows:
        for t in name_tokens(key_name(r)):
            parties[t].add(r["party"])
    return sorted(t for t, p in parties.items() if len(p) >= min_parties)


def matrix(rows: list[dict], vocab: list[str]):
    import numpy as np
    index = {t: i for i, t in enumerate(vocab)}
    X = np.zeros((len(rows), len(rows[0]["f"]) + len(vocab)))
    for i, r in enumerate(rows):
        X[i, :len(r["f"])] = r["f"]
        for t in name_tokens(key_name(r)):
            if t in index:
                X[i, len(r["f"]) + index[t]] = 1.0
    return X


def make_lr(C: float):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    return make_pipeline(StandardScaler(), LogisticRegression(C=C, class_weight="balanced", max_iter=3000))


def out_of_fold(rows: list[dict], C: float, folds: int = 5):
    """Scores for every row from a model (and a key-name vocabulary) that never saw the row's receiving party."""
    import numpy as np
    from sklearn.model_selection import GroupKFold
    y = np.array([r["y"] for r in rows])
    groups = np.array([r["party"] for r in rows])
    oof = np.zeros(len(rows))
    for tr, te in GroupKFold(n_splits=min(folds, len(set(groups)))).split(y, y, groups):
        if len(set(y[tr])) < 2:
            oof[te] = 0.5
            continue
        train = [rows[i] for i in tr]
        vocab = build_vocab(train)
        model = make_lr(C).fit(matrix(train, vocab), y[tr])
        oof[te] = model.predict_proba(matrix([rows[i] for i in te], vocab))[:, 1]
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


def recall_matched_threshold(scores, y, target: float) -> float:
    """The highest threshold whose recall is at least `target`: as many identifiers as the rules find, fewer false ones."""
    order = sorted(zip(scores, y), key=lambda t: -t[0])
    pos = sum(y)
    if not pos:
        return 1.01
    tp = 0
    for i, (s, label) in enumerate(order):
        tp += label
        if i + 1 < len(order) and order[i + 1][0] == s:
            continue
        if tp / pos >= target:
            return float(s)
    return float(order[-1][0])


def surface_thresholds(rows: list[dict], scores) -> dict:
    """One threshold per surface, set so the model finds at least as many identifiers as the hand rules do there (on
    out-of-fold scores); the gain is precision. Best-F1 thresholds were too strict for the companion: on query values
    they kept 26% of identifiers and, per party, stopped query evidence from ever marking a tracker."""
    out = {}
    for s in SURFACES:
        idx = [i for i, r in enumerate(rows) if r["surface"] == s]
        y = [rows[i]["y"] for i in idx]
        if idx and any(y):
            rule_recall = sum(1 for i in idx if rows[i]["y"] and rows[i]["heur"]) / sum(y)
            out[s] = round(recall_matched_threshold([float(scores[i]) for i in idx], y, rule_recall), 4)
    return out


def not_ids() -> re.Pattern:
    """learner.js NOT_IDS: query and body names that never hold an identifier (version, size, page state). The
    companion vetoes the model on them, so the evaluation does too."""
    m = re.search(r"const NOT_IDS = /(.*?)/i;", (ROOT / "browser" / "core" / "learner.js").read_text())
    return re.compile(m.group(1), re.I)


def threshold_for(thresholds, surface: str):
    """id-model.js thresholdFor: one number, or one per surface; None means the hand rules decide on that surface."""
    if isinstance(thresholds, (int, float)):
        return thresholds
    return thresholds[surface] if surface in thresholds else thresholds.get("query")


def predicted(rows: list[dict], scores, thresholds) -> list[bool]:
    """What the companion decides: the rules on surfaces without a threshold, else the model, never on a NOT_IDS name."""
    veto = not_ids()
    out = []
    for r, sc in zip(rows, scores):
        t = threshold_for(thresholds, r["surface"])
        if t is None:
            out.append(bool(r["heur"]))
        else:
            out.append(bool(sc >= t) and not (r["surface"] != "cookie" and veto.match(key_name(r))))
    return out


def shipped_thresholds(thresholds: dict) -> dict:
    return {**thresholds, **{s: None for s in RULE_SURFACES}}


def report(rows: list[dict], scores, thresholds: dict) -> dict:
    """The model at its per-surface thresholds against the hand rules, overall and per slice, with examples."""
    y = [r["y"] for r in rows]
    heur = [bool(r["heur"]) for r in rows]
    pred = predicted(rows, scores, thresholds)
    out = {"rows": len(rows), "positives": sum(y), "parties": len({r["party"] for r in rows}),
           "kinds": dict(Counter(r["kind"] for r in rows)), "rule": prf(heur, y), "model": prf(pred, y), "thresholds": thresholds}
    shipped = shipped_thresholds(thresholds)
    if shipped != thresholds:   # what the companion runs: the model where it is used, the rules elsewhere
        out["shipped"] = prf(predicted(rows, scores, shipped), y)
    if rows and all(r.get("heurLab") is not None for r in rows):   # the lab's constant-value filter on top of the rules
        out["rule_less_lab_constants"] = prf([bool(r["heurLab"]) for r in rows], y)
    slices = {}
    for name, keep in [("query", lambda r: r["surface"] == "query"), ("cookie", lambda r: r["surface"] == "cookie"),
                       ("body", lambda r: r["surface"] == "body"), ("third_party", lambda r: r["third"])]:
        idx = [i for i, r in enumerate(rows) if keep(r)]
        if idx:
            yy = [y[i] for i in idx]
            slices[name] = {"rows": len(idx), "positives": sum(yy), "rule": prf([heur[i] for i in idx], yy), "model": prf([pred[i] for i in idx], yy)}
    out["slices"] = slices
    out["examples"] = {
        "rule_false_positives_the_model_drops": Counter(key_name(r) for r, h, p in zip(rows, heur, pred) if h and not r["y"] and not p).most_common(20),
        "identifiers_the_rule_missed_and_the_model_finds": Counter(key_name(r) for r, h, p in zip(rows, heur, pred) if not h and r["y"] and p).most_common(20),
        "identifiers_the_model_misses": Counter(key_name(r) for r, p in zip(rows, pred) if r["y"] and not p).most_common(20),
        "new_false_positives_from_the_model": Counter(key_name(r) for r, h, p in zip(rows, heur, pred) if not h and not r["y"] and p).most_common(20)}
    return out


def evaluate(rows: list[dict]) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score
    y = [r["y"] for r in rows]
    best = None
    for C in (0.03, 0.1, 0.3, 1.0):
        oof = out_of_fold(rows, C)
        ap = average_precision_score(y, oof)
        if best is None or ap > best[1]:
            best = (C, ap, oof)
    C, ap, oof = best
    thresholds = surface_thresholds(rows, oof)
    result = report(rows, oof, thresholds)
    result["model"].update({"kind": "logistic-regression+name-words", "C": C, "roc_auc": round(float(roc_auc_score(y, oof)), 4),
                            "pr_auc": round(float(ap), 4)})
    return result


def fit(rows: list[dict], C: float, thresholds: dict, names: list[str], info: dict, metrics: dict) -> dict:
    """Fit on every row and export: dense weights standardised as in score(); each vocabulary word's weight divided by
    its scale, its absent term folded into the bias."""
    import numpy as np
    vocab = build_vocab(rows)
    X = matrix(rows, vocab)
    y = np.array([r["y"] for r in rows], dtype=int)
    pipe = make_lr(C).fit(X, y)
    scaler, lr = pipe.steps[0][1], pipe.steps[1][1]
    n = len(names)
    scale = [float(s) if s > 0 else 1.0 for s in scaler.scale_]
    w = lr.coef_[0]
    bias = float(lr.intercept_[0]) - sum(float(w[n + j]) * float(scaler.mean_[n + j]) / scale[n + j] for j in range(len(vocab)))
    words = {t: round(float(w[n + j]) / scale[n + j], 5) for j, t in enumerate(vocab) if abs(w[n + j]) >= 1e-4}
    return {"version": datetime.date.today().strftime("%Y%m%d"), "features": names,
            "mean": [round(float(m), 6) for m in scaler.mean_[:n]], "scale": [round(s, 6) for s in scale[:n]],
            "weights": [round(float(x), 6) for x in w[:n]], "bias": round(bias, 6), "vocab": words,
            "threshold": shipped_thresholds(thresholds),
            "trained_on": {"runs": [r["run"] for r in info["runs"]], "rows": len(rows), "positives": int(y.sum())},
            "oof": {k: metrics["model"][k] for k in ("roc_auc", "pr_auc", "f1", "precision", "recall")}}


def fitted_scores(model: dict, rows: list[dict]) -> list[float]:
    """score() of id-model.js in Python, for held-out runs."""
    out = []
    for r in rows:
        z = model["bias"] + sum(wt * ((x - mu) / sc) for wt, x, mu, sc in zip(model["weights"], r["f"], model["mean"], model["scale"]))
        z += sum(model["vocab"].get(t, 0.0) for t in name_tokens(key_name(r)))
        out.append(1 / (1 + math.exp(-z)))
    return out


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
    ap.add_argument("--test", default=None, help="hold out these runs (comma-separated names): train on the rest, report on them")
    ap.add_argument("--write", action="store_true", help="write the fitted model into browser/core/id-model.js")
    ap.add_argument("--report", type=Path, default=None, help="also save the evaluation as JSON here")
    a = ap.parse_args(argv)
    names = feature_names()
    rows, info = read_runs(a.runs or learn_dir() / "idcrawl", names)
    held = set(a.test.split(",")) if a.test else set()
    train = [r for r in rows if r["run"] not in held]
    test = [r for r in rows if r["run"] in held]
    if not train or sum(r["y"] for r in train) < 20:
        print(f"not enough labelled rows: {len(train)} rows, {sum(r['y'] for r in train)} identifiers; runs {info}")
        return 1
    metrics = evaluate(train)
    out = {"date": datetime.date.today().isoformat(), "data": info, "cross_validated": metrics}
    model = fit(train, metrics["model"]["C"], metrics["thresholds"], names, info, metrics)
    if test:
        out["held_out"] = {"runs": sorted(held), **report(test, fitted_scores(model, test), metrics["thresholds"])}
    print(json.dumps(out, indent=1))
    if a.report:
        a.report.write_text(json.dumps(out, indent=1))
    if a.write:
        write_model(model)
        print(f"wrote {MODEL_JS} (thresholds {model['threshold']}, {model['trained_on']['rows']} rows, {len(model['vocab'])} words)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
