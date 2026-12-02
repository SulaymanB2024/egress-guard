"""Offline browser URL classifier: EasyPrivacy matching, labels, features, threshold and feed output."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn import abp, browser_classifier as bc, store  # noqa: E402

try:
    import sklearn  # noqa: F401
    HAVE_SKLEARN = True
except ImportError:  # training runs in the uv environment under learn/browser
    HAVE_SKLEARN = False

LIST = """[Adblock Plus 2.0]
! comment
example.com##.ad
||tracker.example^
/pixel.gif?
||cdn.example/analytics/*$third-party
@@||tracker.example/ok^
||site-only.example^$domain=news.example
||first-only.example^$~third-party
/regex[0-9]+/
||rewrite.example^$removeparam=x
@@||page.example^$document
"""


class MatcherTest(unittest.TestCase):
    def setUp(self):
        self.m = abp.Matcher.from_text(LIST)

    def test_anchors_separators_and_wildcards(self):
        self.assertTrue(self.m.blocked("https://a.tracker.example/x", "s.example"))
        self.assertTrue(self.m.blocked("https://x.example/img/pixel.gif?id=1", "s.example"))
        self.assertFalse(self.m.blocked("https://x.example/pixel.gifs", "s.example"))
        self.assertTrue(self.m.blocked("https://cdn.example/analytics/v1.js", "s.example"))
        self.assertFalse(self.m.blocked("https://nottracker.example/x", "s.example"), "|| anchors at a label boundary")

    def test_exceptions_options_and_skipped_filters(self):
        self.assertFalse(self.m.blocked("https://tracker.example/ok/1", "s.example"), "@@ lifts the block")
        self.assertTrue(self.m.blocked("https://site-only.example/a", "news.example"))
        self.assertFalse(self.m.blocked("https://site-only.example/a", "other.example"), "$domain is the page's site")
        self.assertFalse(self.m.blocked("https://first-only.example/a", "s.example", third_party=True))
        self.assertTrue(self.m.blocked("https://first-only.example/a", "s.example", third_party=False))
        self.assertFalse(self.m.blocked("https://rewrite.example/a?x=1", "s.example"), "modifying filters are not blocks")
        self.assertEqual(abp.parse("/regex[0-9]+/"), None)
        self.assertEqual(abp.parse("example.com##.ad"), None)
        self.assertEqual(abp.parse("@@||page.example^$document"), None)

    def test_tokens_must_appear_whole(self):
        self.assertEqual(abp.best_token("||tracker.example^"), "tracker")
        self.assertEqual(abp.best_token("/pixel.gif?"), "pixel")
        self.assertEqual(abp.best_token("pixel*"), None)


def batch(observations):
    return json.dumps({"schema": 1, "observations": observations, "feedback": []})


def obs(site, party, paths=None, blocked=None, blocked_by=None, types=None, hosts=None, **extra):
    features = {"types": types or {"image": 2}, "paths": paths or {}, "hosts": hosts or {f"px.{party}": 2}, **extra}
    if blocked:
        features["blocked_paths"] = blocked
        features["blocked_by"] = blocked_by or {"trackers": 1}
    return {"layer": "browser", "actor": site, "host": party, "count": 3, "blocked": sum((blocked or {}).values()), "features": features}


class DatasetTest(unittest.TestCase):
    def test_labels_from_browser_blocks_and_easyprivacy(self):
        rows = []
        with tempfile.TemporaryDirectory() as d:
            file = Path(d) / "batches.jsonl"
            file.write_text("\n".join([
                batch([obs("a.example", "listed.example", blocked={"/c": 1}),
                       obs("a.example", "strict.example", blocked={"/s": 1}, blocked_by={"strict": 1}),
                       obs("a.example", "cdn.example", paths={"/analytics/v1.js": 1, "/lib.js": 2}),
                       obs("b.example", "unknown.example", paths={"/v1/collect": 3}, id_query=2)]),
                "not json"]))
            rows = bc.read_rows(None, batches=[file])
        self.assertEqual(len(rows), 4)
        samples = {(s["party"], s["path"]): s for s in bc.build_dataset(rows, abp.Matcher.from_text(LIST))}
        self.assertEqual(samples[("listed.example", "/c")]["label"], 1, "blocked by a tracking list in the browser")
        self.assertEqual(samples[("strict.example", "/s")]["label"], 0, "a Strict-mode block is not a tracker label")
        self.assertEqual(samples[("cdn.example", "/analytics/v1.js")]["label"], 1, "EasyPrivacy blocks the address")
        self.assertIn("EasyPrivacy", samples[("cdn.example", "/analytics/v1.js")]["why"])
        self.assertEqual(samples[("cdn.example", "/lib.js")]["label"], 0)
        self.assertEqual(samples[("unknown.example", "/v1/collect")]["evidence"], 2)
        for s in samples.values():
            self.assertEqual(len(bc.features(s)), len(bc.FEATURE_NAMES))

    def test_feature_keys_decode_like_the_companion_writes_them(self):
        self.assertEqual(bc.decode_key(":collect:v2"), ("/collect/v2", False))
        self.assertEqual(bc.decode_key(":a__b:c_3ad"), ("/a_b/c:d", False))
        self.assertEqual(bc.decode_key(":x_20y:_c3_bc_3f"), ("/x y/\u00fc?", False))
        self.assertEqual(bc.decode_key(":long:pa_zz"), ("/long/pa", True))
        self.assertEqual(bc.decode_key("/raw/path"), ("/raw/path", False), "keys written before the encoding")
        self.assertEqual(bc.decode_key(":bad_g"), (None, False))
        rows = [{"site": "a.example", "party": "t.example", "count": 1, "blocked": 0,
                 "features": {"paths": {":collect": 1, ":very:long_zz": 1}, "types": {"ping": 1}, "beacon": 1}}]
        samples = {s["path"]: s for s in bc.build_dataset(rows)}
        self.assertEqual(samples["/collect"]["cut"], False)
        self.assertEqual(samples["/very/long"]["cut"], True, "a cut path is never published as an exact address")

    def test_threshold_is_the_lowest_score_reaching_the_precision(self):
        scores = [0.99, 0.95, 0.9, 0.8, 0.7, 0.2]
        labels = [1, 1, 1, 0, 1, 0]
        threshold, stats = bc.choose_threshold(scores, labels, 0.75)
        self.assertEqual(threshold, 0.7)
        self.assertEqual(stats, {"precision": 0.8, "recall": 1.0})
        self.assertEqual(bc.choose_threshold([0.5], [0], 0.9)[0], 1.01, "no threshold reaches it: nothing is published")

    def test_never_learned_parties_come_from_the_companion(self):
        exempt = bc.never_learn()
        for party in ("stripe.com", "okta.com", "hcaptcha.com", "onetrust.com"):
            self.assertIn(party, exempt)


@unittest.skipUnless(HAVE_SKLEARN, "scikit-learn lives in the uv environment under learn/browser")
class TrainTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = patch.dict(os.environ, {"EGRESS_LEARN_DB": str(Path(self.dir.name) / "learn.sqlite3")})
        env.start()
        self.addCleanup(env.stop)

    def test_trains_ranks_unlisted_addresses_and_publishes_a_feed(self):
        rows = []
        for i in range(60):
            site = f"s{i % 12}.example"
            rows.append(obs(site, f"trk{i}.example", blocked={"/collect": 2, f"/pixel{i}.gif": 1}, types={"image": 3, "ping": 2}))
            rows.append(obs(site, f"cdn{i}.example", paths={f"/assets/app{i}.js": 3, "/fonts/inter.woff2": 1}, types={"script": 3, "font": 1}))
        for i in range(6):
            for j in range(3):
                rows.append(obs(f"s{j}.example", f"new{i}.example", paths={"/collect": 2, "/pixel.gif": 1}, types={"image": 3, "ping": 2}, beacon=2))
        rows = bc.read_rows(None, batches=[]) + [{"site": r["actor"], "party": r["host"], "count": r["count"], "blocked": r["blocked"],
                                                  "features": r["features"]} for r in rows]
        samples = bc.build_dataset(rows)
        result = bc.train(samples, precision=0.9)
        self.assertGreater(result["metrics"]["auc"], 0.9)
        picked = bc.candidates(samples, result["scores"], result["threshold"])
        self.assertTrue(picked, "the unlisted beacon parties are ranked")
        self.assertTrue(all(p["party"].startswith("new") for p in picked), [p["party"] for p in picked])
        db = store.connect()
        report = bc.publish(db, picked, result["metrics"], version="test")
        feed = Path(report["feed"]).read_text().splitlines()
        self.assertTrue(feed[0].startswith("# learned-browser-T2"))
        self.assertIn("new0.example/collect", feed)
        self.assertEqual(db.execute("SELECT count(*) FROM predictions WHERE model=?", (bc.MODEL,)).fetchone()[0], len(picked))
        db.close()


if __name__ == "__main__":
    unittest.main()
