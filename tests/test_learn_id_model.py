"""learn/id_model.py: reading crawl runs, the threshold and its bound, and writing the model into id-model.js."""
import json
import tempfile
import unittest
from pathlib import Path

from learn import id_model


class IdModelTest(unittest.TestCase):
    def test_wilson_lower_bound(self):
        self.assertIsNone(id_model.wilson_lower(0, 0))
        self.assertAlmostEqual(id_model.wilson_lower(59, 59), 0.939, places=2)
        self.assertLess(id_model.wilson_lower(9, 10), 0.9)

    def test_prf_and_best_f1_threshold(self):
        y = [1, 1, 1, 0, 0, 0]
        scores = [0.9, 0.8, 0.4, 0.7, 0.2, 0.1]
        t = id_model.best_f1_threshold(scores, y)
        self.assertEqual(t, 0.4)
        m = id_model.prf([s >= t for s in scores], y)
        self.assertEqual((m["tp"], m["fp"], m["fn"]), (3, 1, 0))
        self.assertEqual(m["precision"], 0.75)

    def test_read_runs_keeps_labelled_rows_once_and_skips_stale_features(self):
        names = ["a", "b"]
        with tempfile.TemporaryDirectory() as d:
            good, stale = Path(d, "r1"), Path(d, "r0")
            good.mkdir(), stale.mkdir()
            (good / "run.json").write_text(json.dumps({"features": names}))
            (stale / "run.json").write_text(json.dumps({"features": ["a"]}))
            row = {"site": "s", "page": 0, "host": "h", "party": "h", "third": True, "surface": "query", "key": "uid", "h": "x",
                   "heur": True, "f": [1, 2]}
            lines = [dict(row, kind="persistent"), dict(row, kind="persistent"), dict(row, h="y", kind="constant"),
                     dict(row, h="z", kind="near"), dict(row, h="w", kind="unlabelled")]
            (good / "tokens.jsonl").write_text("\n".join(json.dumps(r) for r in lines) + "\n")
            (stale / "tokens.jsonl").write_text(json.dumps(dict(row, kind="persistent")) + "\n")
            rows, info = id_model.read_runs(Path(d), names)
        self.assertEqual([(r["h"], r["y"]) for r in rows], [("x", 1), ("y", 0)])
        self.assertEqual(info["skipped"], ["r0"])

    def test_write_model_replaces_only_the_marked_line(self):
        with tempfile.TemporaryDirectory() as d:
            js = Path(d, "id-model.js")
            js.write_text("a\n  // <model> written by x\n  const MODEL = null;\n  // </model>\nb\n")
            id_model.write_model({"bias": 1}, js)
            self.assertEqual(js.read_text(), 'a\n  // <model> written by x\n  const MODEL = {"bias":1};\n  // </model>\nb\n')

    def test_feature_names_match_the_javascript(self):
        names = id_model.feature_names()
        self.assertIn("entropy", names)
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
