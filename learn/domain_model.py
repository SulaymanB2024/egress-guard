"""Domain risk model: two heads (tracker/ad, malware/phishing), each a character n-gram name model stacked under a
LightGBM model of the point-in-time features, isotonic-calibrated so a threshold maps to a precision.

Runs in the training environment only (learn/env, managed by uv; never part of the shipped package):

    uv run --project learn/env python -m learn.domain_model score --features F.jsonl.gz --out DIR
    uv run --project learn/env python -m learn.domain_model evaluate --features F.jsonl.gz --cutoff 2026-11-20 --out DIR

Lists as labels are circular, so: every score a host gets comes from models that never saw its registrable domain
(grouped cross-fitting), thresholds are set on held-out scores, and nothing here enforces anything; the policy step
(learn/domain_policy.py) decides what may be promoted, with a second, independent signal.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn.domain_features import read_rows  # noqa: E402

HEADS = ("tracker", "malware")
TARGET_PRECISION = 0.99
MIN_SUPPORT = 20            # positives above a threshold before it may be used
FOLDS = 5
SEED = 20261201
LGB_PARAMS = dict(objective="binary", n_estimators=300, learning_rate=0.05, num_leaves=31, min_child_samples=20,
                  subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0, verbose=-1,
                  random_state=SEED, n_jobs=4)
HASHER = HashingVectorizer(analyzer="char_wb", ngram_range=(3, 5), n_features=2 ** 18, alternate_sign=False,
                           norm="l2", lowercase=False)


def matrix(rows: list[dict], names: list[str] | None = None) -> tuple[np.ndarray, list[str]]:
    names = names or sorted({k for r in rows for k in r["f"]})
    X = np.full((len(rows), len(names)), np.nan, dtype=np.float64)
    for i, r in enumerate(rows):
        f = r["f"]
        for j, k in enumerate(names):
            v = f.get(k)
            if v is not None:
                X[i, j] = float(v)
    return X, names


def texts(rows: list[dict]) -> list[str]:
    return [r["host"].replace(".", " ") for r in rows]


def head_rows(rows: list[dict], head: str) -> np.ndarray:
    """Rows a head trains on: this Mac's hosts, plus the list-only sample for the malware head (few local positives)."""
    return np.array([(not r["sample"]) or head == "malware" for r in rows])


def folds(y: np.ndarray, groups: list[str], n: int = FOLDS):
    n = max(2, min(n, int(y.sum()), len(set(groups))))
    return StratifiedGroupKFold(n_splits=n, shuffle=True, random_state=SEED).split(np.zeros(len(y)), y, groups)


def fit_name_model(T, y) -> LogisticRegression:
    model = LogisticRegression(C=0.5, class_weight="balanced", solver="liblinear", max_iter=200)
    return model.fit(T, y)


def fit_tree(X, y) -> lgb.LGBMClassifier:
    return lgb.LGBMClassifier(**LGB_PARAMS).fit(X, y)


def cross_fit(rows: list[dict], head: str, X: np.ndarray, T) -> tuple[np.ndarray, np.ndarray]:
    """Out-of-fold name score and model score for every row the head trains on (others: NaN)."""
    use = head_rows(rows, head)
    idx = np.where(use)[0]
    y = np.array([rows[i][f"y_{head}"] for i in idx])
    groups = [rows[i]["reg"] for i in idx]
    name_oof = np.full(len(rows), np.nan)
    score_oof = np.full(len(rows), np.nan)
    if y.sum() < 2 or y.sum() == len(y):
        return name_oof, score_oof
    for train, test in folds(y, groups):
        tr, te = idx[train], idx[test]
        name = fit_name_model(T[tr], y[train])
        # The tree sees the name score of its own training rows from an inner split, so it doesn't overtrust it.
        inner = np.full(len(tr), np.nan)
        for itr, ite in folds(y[train], [groups[k] for k in train], 3):
            inner[ite] = fit_name_model(T[tr[itr]], y[train][itr]).predict_proba(T[tr[ite]])[:, 1]
        Xtr = np.column_stack([X[tr], inner])
        tree = fit_tree(Xtr, y[train])
        name_oof[te] = name.predict_proba(T[te])[:, 1]
        score_oof[te] = tree.predict_proba(np.column_stack([X[te], name_oof[te]]))[:, 1]
    return name_oof, score_oof


def calibrate(raw: np.ndarray, y: np.ndarray) -> IsotonicRegression:
    return IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(raw, y)


def threshold_for(p: np.ndarray, y: np.ndarray, target: float = TARGET_PRECISION, support: int = MIN_SUPPORT):
    """Lowest score whose flagged set reaches the target precision with enough positives; None if none does."""
    order = np.argsort(-p, kind="stable")
    tp = np.cumsum(y[order])
    k = np.arange(1, len(order) + 1)
    prec = tp / k
    best = None
    for i in range(len(order)):
        if i + 1 < len(order) and p[order[i + 1]] == p[order[i]]:
            continue  # only cut between distinct scores
        if prec[i] >= target and tp[i] >= support:
            best = (float(p[order[i]]), float(prec[i]), int(tp[i]), int(k[i] - tp[i]))
    return best


def recall_at_fpr(p: np.ndarray, y: np.ndarray, fpr: float) -> float:
    neg = np.sort(p[y == 0])[::-1]
    if len(neg) == 0 or y.sum() == 0:
        return float("nan")
    k = int(math.floor(fpr * len(neg)))
    cut = neg[k] if k < len(neg) else -np.inf
    return float((p[y == 1] > cut).mean())


def flag_metrics(flag: np.ndarray, y: np.ndarray) -> dict:
    flag = flag.astype(bool)
    pos, neg = y == 1, y == 0
    return {"recall": float(flag[pos].mean()) if pos.any() else float("nan"),
            "fpr": float(flag[neg].mean()) if neg.any() else float("nan"),
            "precision": float(y[flag].mean()) if flag.any() else float("nan"), "flagged": int(flag.sum())}


def score_metrics(p: np.ndarray, y: np.ndarray) -> dict:
    out = {"n": int(len(y)), "positives": int(y.sum())}
    if 0 < y.sum() < len(y):
        out.update({"roc_auc": float(roc_auc_score(y, p)), "pr_auc": float(average_precision_score(y, p)),
                    "recall_at_fpr_0.1%": recall_at_fpr(p, y, 0.001), "recall_at_fpr_1%": recall_at_fpr(p, y, 0.01)})
    return out


def baselines(rows: list[dict], head: str, y: np.ndarray, names: list[str], X: np.ndarray) -> dict:
    col = {n: i for i, n in enumerate(names)}
    nrd = X[:, col["nrd_age"]]
    out = {"nrd_under_14_days": flag_metrics(np.nan_to_num(nrd, nan=1e9) < 14, y),
           "same_owner_sibling_listed": flag_metrics(np.nan_to_num(X[:, col[f"sib_any_{head}"]]) > 0, y)}
    return out


def fit_full(rows: list[dict], head: str, X: np.ndarray, T):
    """Models on every row the head trains on, for scoring rows outside it (a later time split)."""
    use = head_rows(rows, head)
    idx = np.where(use)[0]
    y = np.array([rows[i][f"y_{head}"] for i in idx])
    groups = [rows[i]["reg"] for i in idx]
    inner = np.full(len(idx), np.nan)
    for itr, ite in folds(y, groups):
        inner[ite] = fit_name_model(T[idx[itr]], y[itr]).predict_proba(T[idx[ite]])[:, 1]
    name = fit_name_model(T[idx], y)
    tree = fit_tree(np.column_stack([X[idx], inner]), y)
    raw_oof = cross_fit(rows, head, X, T)[1][idx]
    mac = np.array([not rows[i]["sample"] for i in idx])
    iso = calibrate(raw_oof[mac], y[mac])
    # held-out (cross-fitted) calibrated scores of this Mac's training hosts, for choosing a threshold
    return (name, tree, iso), (iso.predict(raw_oof[mac]), y[mac])


def predict(models, X, T) -> tuple[np.ndarray, np.ndarray]:
    name, tree, iso = models
    n = name.predict_proba(T)[:, 1]
    raw = tree.predict_proba(np.column_stack([X, n]))[:, 1]
    return raw, iso.predict(raw)


def reasons(tree: lgb.LGBMClassifier, X: np.ndarray, names: list[str], k: int = 3) -> list[str]:
    contrib = tree.booster_.predict(X, pred_contrib=True)[:, :-1]
    out = []
    for row in contrib:
        top = np.argsort(-row)[:k]
        out.append(",".join(f"{names[j]}{row[j]:+.2f}" for j in top if row[j] > 0))
    return out


# ---------------------------------------------------------------- commands

def cmd_score(args) -> dict:
    """Cross-fitted, calibrated scores for every host this Mac saw; thresholds from those held-out scores."""
    rows = read_rows(args.features)
    X, names = matrix(rows)
    T = HASHER.transform(texts(rows))
    mac = np.array([not r["sample"] for r in rows])
    report = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "features": names, "heads": {}}
    scores = {r["host"]: {} for r, m in zip(rows, mac) if m}
    for head in HEADS:
        name_oof, raw = cross_fit(rows, head, X, T)
        y = np.array([r[f"y_{head}"] for r in rows])
        ok = mac & ~np.isnan(raw)
        if ok.sum() == 0 or y[ok].sum() == 0:
            report["heads"][head] = {"skipped": "no positives"}
            continue
        iso = calibrate(raw[ok], y[ok])
        p = np.full(len(rows), np.nan)
        p[ok] = iso.predict(raw[ok])
        thr = threshold_for(p[ok], y[ok])
        # Explanations from one model on all rows (the scores themselves stay cross-fitted).
        use = head_rows(rows, head)
        tree = fit_tree(np.column_stack([X[use], name_oof[use]]), y[use])
        why = reasons(tree, np.column_stack([X[ok], name_oof[ok]]), names + ["name_score"])
        imp = sorted(zip(names + ["name_score"], tree.booster_.feature_importance("gain")), key=lambda t: -t[1])[:15]
        for i, w in zip(np.where(ok)[0], why):
            scores[rows[i]["host"]][head] = {"p": round(float(p[i]), 5), "raw": round(float(raw[i]), 5), "why": w}
        report["heads"][head] = {
            "oof": score_metrics(raw[ok], y[ok]),  # ranking metrics on raw scores: calibration ties them in steps
            "threshold": None if thr is None else {"score": thr[0], "precision": thr[1], "tp": thr[2], "fp": thr[3]},
            "top_features": [[k, round(float(v), 1)] for k, v in imp],
        }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "scores.json").write_text(json.dumps(scores, separators=(",", ":")))
    (args.out / "report.json").write_text(json.dumps(report, indent=1))
    return report


def cmd_evaluate(args) -> dict:
    """Time split on this Mac's first sightings: train on hosts first seen before the cutoff (features built with
    only the labels known then), score the hosts first seen after it, compare with the baselines."""
    rows = read_rows(args.features)
    cutoff = time.mktime(time.strptime(args.cutoff, "%Y-%m-%d"))
    train = [r for r in rows if r["sample"] or r["first_seen"] < cutoff]
    # Test on the hosts the guard ledger saw: blocked-name logs start later than the ledger, so their hosts look
    # "new" at the cutoff only because logging began, which would inflate the test set's share of listed names.
    test = [r for r in rows if not r["sample"] and r["first_seen"] >= cutoff
            and (not args.test_channel or args.test_channel in r.get("channels", [args.test_channel]))]
    Xtr, names = matrix(train)
    Xte, _ = matrix(test, names)
    Ttr, Tte = HASHER.transform(texts(train)), HASHER.transform(texts(test))
    report = {"cutoff": args.cutoff, "test_channel": args.test_channel, "train": len(train), "test": len(test),
              "heads": {}}
    for head in HEADS:
        models, held_out = fit_full(train, head, Xtr, Ttr)
        raw, p = predict(models, Xte, Tte)
        y = np.array([r[f"y_{head}"] for r in test])
        name_only = models[0].predict_proba(Tte)[:, 1]
        thr = threshold_for(*held_out)  # chosen on the training side, applied to the test side
        at = flag_metrics(p >= thr[0], y) if thr else None
        report["heads"][head] = {
            "model": score_metrics(raw, y), "name_model_only": score_metrics(name_only, y),
            "threshold_from_train": None if thr is None else {"score": thr[0], "train_precision": thr[1]},
            "at_threshold_on_test": at, "baselines": baselines(test, head, y, names, Xte),
        }
    report["per_list"] = per_list(rows, cutoff, names, args.test_channel) if args.per_list else None
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / f"evaluate-{args.cutoff}.json").write_text(json.dumps(report, indent=1))
    return report


def family(source: str) -> str:
    """One name per list across today's feed and its history copy (hist:hagezi-tif is hagezi-tif-full)."""
    base = source.split(":", 1)[1] if source.startswith("hist:") else source
    return {"hagezi-tif": "hagezi-tif-full"}.get(base, base)


def per_list(rows: list[dict], cutoff: float, names: list[str], channel: str | None = None) -> dict:
    """For each big list S: can the model predict S's verdicts on new hosts better than the union of every other
    list can? Label = listed by S; baseline = listed by any other list. Recall is also given on S-only names (no
    other list has them), the region where any gain over the lists has to come from."""
    out = {}
    counts: dict[str, int] = {}
    for r in rows:
        if not r["sample"]:
            for s in r["sources"]:
                counts[s] = counts.get(s, 0) + 1
    seen_families = set()
    for source in [s for s, n in sorted(counts.items(), key=lambda t: -t[1]) if n >= 50]:
        if family(source) in seen_families:
            continue  # "hist:easyprivacy" and "easyprivacy" are one list
        seen_families.add(family(source))
        head = "malware" if family(source) in ("hagezi-tif-full", "phishing-army", "urlhaus") else "tracker"
        def relabel(r):
            r = dict(r)
            r[f"y_{head}"] = int(source in r["sources"])
            return r
        train = [relabel(r) for r in rows if (r["first_seen"] < cutoff and not r["sample"]) or (r["sample"] and head == "malware")]
        test = [relabel(r) for r in rows if not r["sample"] and r["first_seen"] >= cutoff
                and (not channel or channel in r.get("channels", [channel]))]
        if sum(r[f"y_{head}"] for r in train) < 20 or sum(r[f"y_{head}"] for r in test) < 5:
            continue
        Xtr, _ = matrix(train, names)
        Xte, _ = matrix(test, names)
        models, _ = fit_full(train, head, Xtr, HASHER.transform(texts(train)))
        p, _ = predict(models, Xte, HASHER.transform(texts(test)))  # raw scores: ranks without calibration ties
        y = np.array([r[f"y_{head}"] for r in test])
        fam = family(source)
        others = np.array([any(family(s) != fam for s in r["sources"]) for r in test])
        only = np.array([source in r["sources"] and all(family(s) == fam for s in r["sources"]) for r in test])
        base = flag_metrics(others, y)
        # model recall at the same false-positive rate the union of other lists has
        neg = np.sort(p[y == 0])[::-1]
        k = int(base["fpr"] * len(neg)) if neg.size else 0
        cut = neg[k] if k < len(neg) else -np.inf
        out[source] = {"test_positives": int(y.sum()), "only_this_list": int(only.sum()),
                       "union_of_other_lists": base,
                       "model_at_same_fpr": flag_metrics(p > cut, y),
                       "model_recall_on_list_only_names": float((p[only] > cut).mean()) if only.any() else None,
                       "model_recall_at_fpr_1%": recall_at_fpr(p, y, 0.01)}
    return out


def cmd_backtest(args) -> dict:
    """Rows built by learn/domain_backtest.py: labels as of the earlier list date, y_later as of the later one. The
    hosts the list added in between, among those it did not list before, are what the model should have caught."""
    rows = read_rows(args.features)
    X, names = matrix(rows)
    T = HASHER.transform(texts(rows))
    head = "tracker"
    _, raw = cross_fit(rows, head, X, T)
    y = np.array([r[f"y_{head}"] for r in rows])
    later = np.array([r.get("y_later", 0) for r in rows])
    iso = calibrate(raw, y)
    p = iso.predict(raw)
    thr = threshold_for(p, y)
    unl = y == 0
    added = later[unl]
    pu = p[unl]
    urows = [r for r in rows if r[f"y_{head}"] == 0]
    col = {n: i for i, n in enumerate(names)}
    Xu = X[unl]

    def day(value, default):
        return time.mktime(time.strptime(value or default, "%Y-%m-%d"))

    # A nightly run flags a host the night after this Mac first sees it; the list's add date lies between the last
    # snapshot without the name (lo) and the first with it (hi).
    flag_day = np.array([r["first_seen"] + 86400 for r in urows])
    add_hi = np.array([day(r.get("added_hi"), args.after_date) for r in urows])
    add_lo = np.array([day(r.get("added_lo"), args.before_date) for r in urows])

    def leads(flag):
        sel = flag & (added == 1)
        hi = sorted(((add_hi[sel] - flag_day[sel]) / 86400).tolist())
        lo = sorted(((add_lo[sel] - flag_day[sel]) / 86400).tolist())
        mid = lambda v: round(v[len(v) // 2], 1) if v else None  # noqa: E731
        return {"caught": len(hi), "median_lead_days": mid(hi), "median_lead_days_conservative": mid(lo),
                "p10_lead_days_conservative": round(lo[len(lo) // 10], 1) if lo else None}

    neg = np.sort(pu[added == 0])[::-1]
    cut1 = neg[int(0.01 * len(neg))] if len(neg) else 1.0
    model = {"threshold": None if thr is None else {"score": thr[0], "precision_vs_labels_then": thr[1]},
             "scores": score_metrics(pu, added),
             "at_fpr_1%": {**flag_metrics(pu > cut1, added), **leads(pu > cut1)}}
    if thr is not None:
        model["at_threshold"] = {**flag_metrics(pu >= thr[0], added), **leads(pu >= thr[0])}
    others = np.array([bool(r.get("other_lists")) for r in rows])[unl]
    base = {"union_of_other_lists_by_later_date": {**flag_metrics(others, added), **leads(others)},
            "nrd_under_14_days": flag_metrics(np.nan_to_num(Xu[:, col["nrd_age"]], nan=1e9) < 14, added),
            "same_owner_sibling_listed": flag_metrics(np.nan_to_num(Xu[:, col["sib_any_tracker"]]) > 0, added)}
    only = added.astype(bool) & ~others
    report = {"before": args.before_date, "after": args.after_date, "hosts": len(rows), "listed_then": int(y.sum()),
              "unlisted_then": int(unl.sum()), "added_between": int(added.sum()),
              "added_no_other_list": int(only.sum()),
              "model_recall_on_added_no_other_list_at_fpr_1%": float((pu[only] > cut1).mean()) if only.any() else None,
              "model": model, "baselines": base,
              "flagged_added_examples": sorted(r["host"] for r, f, a in zip(urows, pu > cut1, added) if f and a)[:40],
              "flagged_not_added_examples": sorted(r["host"] for r, f, a in zip(urows, pu > cut1, added)
                                                   if f and not a)[:40]}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / f"backtest-{args.before_date}-{args.after_date}.json").write_text(json.dumps(report, indent=1))
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--features", type=Path, required=True)
    s.add_argument("--out", type=Path, required=True)
    e = sub.add_parser("evaluate")
    e.add_argument("--features", type=Path, required=True)
    e.add_argument("--cutoff", required=True)
    e.add_argument("--out", type=Path, required=True)
    e.add_argument("--per-list", action="store_true")
    e.add_argument("--test-channel", default="ledger", help="only test on hosts this source saw ('' for all)")
    b = sub.add_parser("backtest")
    b.add_argument("--features", type=Path, required=True)
    b.add_argument("--before-date", required=True)
    b.add_argument("--after-date", required=True)
    b.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    report = {"score": cmd_score, "evaluate": cmd_evaluate, "backtest": cmd_backtest}[args.cmd](args)
    print(json.dumps(report, indent=1, default=str)[:6000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
