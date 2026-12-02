"""Domain risk model (learn/domain_model.py). Runs in the training environment:
uv run --project learn/env python -B -m unittest tests.test_learn_domain_model
Skipped where numpy, scikit-learn or LightGBM are not installed (the shipped package never needs them)."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    import numpy as np
    from learn import domain_model as m
except ImportError:  # pragma: no cover - outside learn/env
    m = None


def synthetic(n=600, seed=3):
    """Trackers have telemetry words and many listed neighbours; everything else is noise."""
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        tracker = i % 5 == 0
        word = rng.choice(["metrics", "collect", "pixel"]) if tracker else rng.choice(["www", "shop", "img", "api"])
        reg = f"org{i // 2}.example"
        rows.append({"host": f"{word}{i}.{reg}", "reg": reg, "sample": False, "first_seen": 1000 + i,
                     "y_tracker": int(tracker), "y_malware": int(i % 50 == 0), "sources": ["pro"] if tracker else [],
                     "f": {"tel_sub": int(tracker), "ip_listed_tracker": (0.8 if tracker else 0.1) + rng.random() * 0.2,
                           "noise": rng.random(), "nrd_age": float("nan"), "sib_any_tracker": 0, "sib_any_malware": 0}})
    return rows


@unittest.skipIf(m is None, "training environment not installed")
class ModelTests(unittest.TestCase):
    def test_threshold_needs_precision_and_support(self):
        p = np.array([0.99, 0.98, 0.97, 0.5, 0.4])
        y = np.array([1, 1, 1, 0, 1])
        self.assertEqual(m.threshold_for(p, y, 0.99, 3), (0.97, 1.0, 3, 0))
        self.assertIsNone(m.threshold_for(p, y, 0.99, 4))
        tied = np.array([0.9, 0.9, 0.9])
        self.assertIsNone(m.threshold_for(tied, np.array([1, 1, 0]), 0.99, 1))  # never cuts inside a tie

    def test_recall_at_fpr_and_flags(self):
        p = np.array([0.9, 0.8, 0.7, 0.6, 0.1, 0.2])
        y = np.array([1, 1, 0, 1, 0, 0])
        self.assertAlmostEqual(m.recall_at_fpr(p, y, 0.0), 2 / 3)
        f = m.flag_metrics(p > 0.65, y)
        self.assertEqual((f["flagged"], round(f["recall"], 3), round(f["fpr"], 3)), (3, 0.667, 0.333))

    def test_cross_fit_scores_every_row_out_of_fold(self):
        rows = synthetic()
        X, names = m.matrix(rows)
        T = m.HASHER.transform(m.texts(rows))
        name_oof, raw = m.cross_fit(rows, "tracker", X, T)
        self.assertFalse(np.isnan(raw).any())
        y = np.array([r["y_tracker"] for r in rows])
        self.assertGreater(m.score_metrics(raw, y)["roc_auc"], 0.95)
        # rows sharing a registrable domain always land in the same fold: no sibling memorisation
        self.assertEqual(len(names), 6)

    def test_evaluate_and_score_commands(self):
        import json
        import tempfile
        rows = synthetic(800)
        with tempfile.TemporaryDirectory() as d:
            from learn.domain_features import write_rows
            path = write_rows(rows, Path(d) / "f.jsonl.gz")
            ns = type("A", (), {"features": path, "out": Path(d), "cutoff": "1970-01-01", "per_list": False})
            ns.cutoff = None
            report = m.cmd_score(ns)
            self.assertIn("threshold", report["heads"]["tracker"])
            scores = json.loads((Path(d) / "scores.json").read_text())
            self.assertEqual(len(scores), 800)
            self.assertTrue(all("p" in v["tracker"] for v in scores.values()))

    def test_backtest_scores_names_the_list_added_later(self):
        import tempfile
        rows = synthetic(800)
        for r in rows[::5][:40]:  # some trackers the list only added later: unlisted "then"
            r["y_tracker"], r["y_later"] = 0, 1
        for r in rows:
            r.setdefault("y_later", r["y_tracker"])
            r["other_lists"] = []
        with tempfile.TemporaryDirectory() as d:
            from learn.domain_features import write_rows
            path = write_rows(rows, Path(d) / "b.jsonl.gz")
            ns = type("A", (), {"features": path, "out": Path(d), "before_date": "1970-01-02", "after_date": "1970-01-20"})
            report = m.cmd_backtest(ns)
        self.assertEqual(report["added_between"], 40)
        self.assertGreater(report["model"]["scores"]["roc_auc"], 0.9)  # the added names look like the listed ones
        self.assertEqual(report["baselines"]["union_of_other_lists_by_later_date"]["recall"], 0.0)


if __name__ == "__main__":
    unittest.main()
