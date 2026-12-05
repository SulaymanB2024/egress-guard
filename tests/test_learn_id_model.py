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

    def test_thresholds_match_the_rules_recall(self):
        y = [1, 1, 1, 1, 0, 0, 0]
        scores = [0.9, 0.8, 0.6, 0.3, 0.7, 0.2, 0.1]
        self.assertEqual(id_model.recall_matched_threshold(scores, y, 0.75), 0.6)
        self.assertEqual(id_model.recall_matched_threshold(scores, y, 1.0), 0.3)
        rows = [{"surface": "query", "y": v, "heur": h} for v, h in zip(y, [1, 1, 1, 0, 1, 1, 1])]
        self.assertEqual(id_model.surface_thresholds(rows, scores), {"query": 0.6})

    def test_rule_surfaces_fall_back_to_the_rules(self):
        rows = [{"surface": "query", "heur": True}, {"surface": "cookie", "heur": True}, {"surface": "cookie", "heur": False}]
        thresholds = id_model.shipped_thresholds({"query": 0.5, "cookie": 0.9, "body": 0.7})
        self.assertIsNone(thresholds["cookie"])
        self.assertEqual(id_model.predicted(rows, [0.1, 0.0, 1.0], thresholds), [False, True, False])
        self.assertEqual(id_model.threshold_for(0.4, "cookie"), 0.4)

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

    def test_name_tokens_match_the_javascript(self):
        import subprocess
        names = ["visitorId_visitor2_42", "deviceInfo.player_mediaEngine", "AMCV_317906C354252E890A4C98BC%40AdobeOrg", "", "_ga_X1Y2",
                 "s:user:mid", "tglr_req", "x-Client-UUID"]
        js = subprocess.run(["node", "-e", "const M=require('./browser/core/id-model.js');"
                             "console.log(JSON.stringify(JSON.parse(process.argv[1]).map(M.nameTokens)))", json.dumps(names)],
                            cwd=id_model.ROOT, capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(js), [id_model.name_tokens(n) for n in names])

    def test_feature_names_match_the_javascript(self):
        names = id_model.feature_names()
        self.assertIn("entropy", names)
        self.assertEqual(len(names), len(set(names)))


class IdNightlyTest(unittest.TestCase):
    def test_slices_rotate_and_cover_the_sample(self):
        import datetime
        from learn import id_nightly
        sites = [f"https://s{i}.example/" for i in range(60)]
        seen = set()
        for d in range(3):
            part = id_nightly.tonight(sites, datetime.date(2026, 12, 5) + datetime.timedelta(days=d), size=25)
            self.assertEqual(len(part), 25)
            seen |= set(part)
        self.assertEqual(len(seen), 60)
        self.assertEqual(id_nightly.tonight([], datetime.date(2026, 12, 5)), [])

    def test_score_run_counts_only_labelled_values_and_checks_feature_names(self):
        from learn import id_nightly
        with tempfile.TemporaryDirectory() as d:
            run = Path(d)
            (run / "run.json").write_text(json.dumps({"schema": 2, "runId": "7ca8e387-078c-40c0-9841-f8d001bf338b", "day": "2026-12-05", "features": ["a"], "rejectOnly": True,
                "profilesRemoved": True, "matrix": [{"publisher": "p.example", "page": 0,
                "arms": {"A1": "ok", "A2": "ok", "B1": "ok"}}], "qualifiedTriplets": 1, "plannedTriplets": 1, "labelled": 4}))
            for file in ("requests.jsonl", "shadow-endpoints.jsonl"):
                (run / file).touch()
            base = {"len": 12, "third": True, "surface": "query", "key": "k", "site": "p.example", "page": 0}
            rows = [dict(base, kind="persistent", party="t.example", heur=True, f=[2.0]),
                    dict(base, kind="constant", party="t.example", heur=True, f=[0.0]),
                    dict(base, kind="ephemeral", party="u.example", heur=False, f=[0.0], surface="cookie", key="uid"),
                    dict(base, kind="near", party="u.example", heur=True, f=[2.0]),
                    dict(base, kind="persistent", len=8, party="u.example", heur=True, f=[2.0])]
            (run / "tokens.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
            model = {"features": ["a"], "bias": -1.0, "weights": [1.0], "mean": [0.0], "scale": [1.0], "vocab": {"uid": 0.9},
                     "threshold": {"query": 0.5, "cookie": 0.6}}
            got = id_nightly.score_run(run, model)
            stale = id_nightly.score_run(run, dict(model, features=["b"]))
        self.assertEqual((got["rows"], got["identifiers"], got["shadow_parties"]), (3, 1, 2))
        self.assertEqual(got["rule"], {"precision": 0.5, "recall": 1.0, "f1": 0.6667})
        self.assertEqual(got["model"], {"precision": 1.0, "recall": 1.0, "f1": 1.0})
        self.assertNotIn("model", stale)


if __name__ == "__main__":
    unittest.main()
