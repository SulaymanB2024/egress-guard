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
    def test_redacted_path_placeholders_never_authorize_endpoint_rules(self):
        rows = [{"site": "a.example", "party": "t.example", "count": 2, "blocked": 1,
                 "features": {"paths": {":reset:__id": 1, ":collect": 1}, "types": {"image": 2}, "id_query": 2,
                              "blocked_paths": {":reset:__id": 1}, "blocked_by": {"trackers": 1}}}]
        samples = {s["path"] for s in bc.build_dataset(rows)}
        self.assertIn("/collect", samples)
        self.assertNotIn("/reset/_id", samples)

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
        threshold, stats = bc.choose_threshold(scores, labels, 0.75, min_support=1)
        self.assertEqual(threshold, 0.7)
        self.assertEqual(stats, {"precision": 0.8, "recall": 1.0, "positives": 4, "negatives": 1})
        self.assertEqual(bc.choose_threshold([0.5], [0], 0.9)[0], 1.01, "no threshold reaches it: nothing is published")

    def test_two_positive_examples_cannot_authorize_a_precision_threshold(self):
        threshold, stats = bc.choose_threshold([0.99, 0.98, 0.2], [1, 1, 0], 0.95)
        self.assertGreater(threshold, 1.0)
        self.assertIsNone(stats["precision"])
        sample = {"label": 0, "blocked": False, "cut": False, "path": "/collect", "party_sites": 3,
                  "party": "new.example", "beacon": 2, "identifier": True}
        self.assertEqual(bc.candidates([sample], [0.999], threshold), [])

    def test_threshold_requires_minimum_positives_and_respects_score_ties(self):
        threshold, stats = bc.choose_threshold([0.99] * 20 + [0.1] * 10, [1] * 20 + [0] * 10, 0.95)
        self.assertEqual(threshold, 0.99)
        self.assertEqual(stats["positives"], 20)
        # Two negatives tied at the last positive cannot be cut out of the set.
        self.assertGreater(bc.choose_threshold([0.99] * 22, [1] * 20 + [0] * 2, 0.95)[0], 1.0)

    def test_same_company_sites_and_the_owners_own_sites_never_make_a_candidate(self):
        """csp.withgoogle.com on Google's own pages is first party (learner.js ENTITIES); chatgpt.com is the owner's own
        site (opened on two days), so its session in a side panel on other sites is not a tracker (Dec 4 2026)."""
        def row(site, party, path, day=None):
            r = obs(site, party, paths={path: 3}, types={"ping": 3}, hosts={f"x.{party}": 3}, beacon=3)
            return {"site": r["actor"], "party": r["host"], "count": r["count"], "blocked": 0, "features": r["features"], **({"day": day} if day else {})}
        rows = [row(site, "csp.withgoogle.com", "/csp/gws/cdt1") for site in ("google.com", "youtube.com", "gmail.com")]
        rows += [row("chatgpt.com", "csp.withgoogle.com", "/csp/gws/cdt1")]
        rows += [row(site, "chatgpt.com", "/ces/v1/rgstr", "2026-12-03") for site in ("github.com", "coinbase.com", "youtube.com")]
        rows += [row("chatgpt.com", "oaistatic.com", "/assets/app.js", day) for day in ("2026-12-02", "2026-12-03")]
        rows += [row(site, "newtracker.example", "/v1/e", "2026-12-03") for site in ("a.example", "b.example")]
        samples = bc.build_dataset(rows)
        by = {s["party"]: s for s in samples}
        self.assertEqual(by["csp.withgoogle.com"]["third_party_sites"], 1, "Google's pages are Google's company, even under a public suffix")
        self.assertFalse(bc.related("google.com", "evilwithgoogle.com", bc.entities()), "a name merely ending in a company's name is not its")
        self.assertEqual(by["chatgpt.com"]["third_party_sites"], 3)
        own = bc.own_sites(rows)
        self.assertEqual(own, {"chatgpt.com"}, "a top site on two days; a crawl row without a day never counts")
        picked = {p["party"] for p in bc.candidates(samples, [0.99] * len(samples), 0.9, own=own)}
        self.assertEqual(picked, {"newtracker.example"})
        self.assertIn("chatgpt.com", {p["party"] for p in bc.candidates(samples, [0.99] * len(samples), 0.9)}, "without own sites it would be proposed")

    def test_never_learned_parties_come_from_the_companion(self):
        exempt = bc.never_learn()
        for party in ("stripe.com", "okta.com", "hcaptcha.com", "onetrust.com"):
            self.assertIn(party, exempt)


class NightlyTest(unittest.TestCase):
    """The standard-library half that runs in the nightly's own Python: the store-side shadow gate and the rollup."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = patch.dict(os.environ, {"EGRESS_LEARN_DB": str(Path(self.dir.name) / "learn.sqlite3")})
        env.start()
        self.addCleanup(env.stop)
        self.db = store.connect()
        self.addCleanup(self.db.close)

    def predict(self, day, entry, tier="T2"):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO predictions(model, version, host, score, tier, reasons, created) VALUES(?,?,?,?,?,?,?)",
                            (bc.MODEL, day.strftime("%Y%m%d"), entry, 0.99, tier, "{}", 0))

    def test_only_addresses_predicted_for_a_week_without_breakage_are_published(self):
        today = bc.datetime.date(2026, 12, 20)
        day = lambda n: today - bc.datetime.timedelta(days=n)  # noqa: E731
        for n in range(8):
            self.predict(day(n), "beacon.example/collect")
            self.predict(day(n), "widget.example/v1/event", tier="T1")
            self.predict(day(n), "broke.example/px")
        for n in range(3):
            self.predict(day(n), "young.example/hit")
        for n in range(20, 28):
            self.predict(day(n), "old.example/gone")
        store.add_feedback(self.db, "browser", "cdn.broke.example", "reload_after_block", site="a.example",
                           ts=bc.time.mktime(day(2).timetuple()))
        store.add_feedback(self.db, "browser", "beacon.example", "user_block", site="a.example", ts=bc.time.mktime(day(1).timetuple()))
        result = bc.publish(self.db, today=today)
        self.assertEqual(bc.feed_entries("T2"), ["beacon.example/collect"], "a user block is not breakage")
        self.assertEqual(bc.feed_entries("T1"), ["widget.example/v1/event"])
        self.assertEqual((result["held"], result["broken"], result["stale"]), (1, 1, 1))
        promoted = self.db.execute("SELECT host, tier, action FROM promotions ORDER BY host").fetchall()
        self.assertEqual(promoted, [("beacon.example/collect", "T2", "promote"), ("widget.example/v1/event", "T1", "promote")])
        # Breakage after publication takes it out of the feed again, recorded as a demotion.
        store.add_feedback(self.db, "browser", "beacon.example", "pause", site="b.example", ts=bc.time.mktime(today.timetuple()))
        bc.publish(self.db, today=today)
        self.assertEqual(bc.feed_entries("T2"), [])
        self.assertEqual(self.db.execute("SELECT action FROM promotions WHERE host='beacon.example/collect' ORDER BY ts DESC").fetchone()[0], "demote")

    def test_two_predictions_a_week_apart_do_not_count_as_seven_nights(self):
        today = bc.datetime.date(2026, 12, 20)
        self.predict(today - bc.datetime.timedelta(days=7), "two.example/collect")
        self.predict(today, "two.example/collect")
        result = bc.publish(self.db, today=today)
        self.assertEqual(result["held"], 1)
        self.assertEqual(bc.feed_entries("T2"), [])

    def test_seven_distinct_prediction_dates_pass_and_duplicates_do_not(self):
        today = bc.datetime.date(2026, 12, 20)
        for n in range(7):
            self.predict(today - bc.datetime.timedelta(days=n), "seven.example/collect")
        self.predict(today - bc.datetime.timedelta(days=8), "repeat.example/collect")
        for run in range(8):
            version = today.strftime("%Y%m%d") + f"-run{run}"
            self.db.execute("INSERT INTO predictions(model, version, host, score, tier, created) VALUES(?,?,?,?,?,?)",
                            (bc.MODEL, version, "repeat.example/collect", .99, "T2", 0))
        self.db.commit()
        result = bc.publish(self.db, today=today)
        self.assertEqual(bc.feed_entries("T2"), ["seven.example/collect"])
        self.assertEqual(result["held"], 1)

    def test_writes_wait_for_a_busy_store(self):
        calls = []

        def flaky(c):
            calls.append(1)
            if len(calls) < 3:
                raise bc.sqlite3.OperationalError("database is locked")
            return "done"
        with patch.object(bc.time, "sleep") as slept:
            self.assertEqual(bc.write(self.db, flaky), "done")
        self.assertEqual((len(calls), slept.call_count), (3, 2))
        with patch.object(bc.time, "sleep"), self.assertRaises(bc.sqlite3.OperationalError):
            bc.write(self.db, lambda c: (_ for _ in ()).throw(bc.sqlite3.OperationalError("no such table: x")))

    def test_rollup_writes_nothing_for_a_day_without_telemetry(self):
        bc.rollup(self.db, days=2)
        self.assertEqual(self.db.execute("SELECT count(*) FROM metrics WHERE name LIKE 'browser.%'").fetchone()[0], 0)

    def test_rollup_writes_the_dashboard_metrics(self):
        today = store.today()
        store.add_observations(self.db, [
            {"day": today, "layer": "browser", "actor": "news.example", "host": "t.example", "count": 5, "blocked": 2, "features": {}},
            {"day": today, "layer": "browser", "actor": "news.example", "host": "news.example", "count": 0, "blocked": 0,
             "features": {"consent": {"rejected": 1, "stored_rejected": 2, "stored_accept_fixed": 1}}},
            {"day": today, "layer": "browser", "actor": "awstrack.me", "host": "awstrack.me", "count": 0, "blocked": 0, "features": {"email": {"direct": 3}}},
            {"day": today, "layer": "browser", "actor": "sendgrid.net", "host": "sendgrid.net", "count": 0, "blocked": 0, "features": {"email": {"stopped": 1, "opened": 1}}},
            {"day": today, "layer": "browser", "actor": bc.COMPANION_HOST, "host": bc.COMPANION_HOST, "count": 0, "blocked": 0,
             "features": {"decisions_shadow_max": 6, "decisions_active_max": 2, "decisions_demoted_max": 1}},
            {"day": today, "layer": "proxy", "actor": "app", "host": "x.example", "count": 9, "features": {}},
        ])
        store.add_feedback(self.db, "browser", "t.example", "pause", site="news.example")
        bc.rollup(self.db, days=1)
        got = dict(self.db.execute("SELECT name, value FROM metrics WHERE day=? AND name LIKE 'browser.%'", (today,)).fetchall())
        for name, value in {"browser.learned_trackers": 2, "browser.learned_shadow": 6, "browser.learned_demoted": 1,
                            "browser.consent_rejected": 1, "browser.consent_verified": 3, "browser.email_links_direct": 3,
                            "browser.email_trackers_stopped": 1, "browser.email_opened_anyway": 1, "browser.requests": 5,
                            "browser.blocked": 2, "browser.sites": 1, "browser.third_parties": 1, "browser.feedback_pause": 1}.items():
            self.assertEqual(got.get(name), value, name)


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
        report = bc.record(db, picked, result["metrics"], version="20261201")
        self.assertTrue(all(e["tier"] == "T2" for e in report["entries"]), "beacon-only parties may be blocked")
        self.assertEqual(db.execute("SELECT count(*) FROM predictions WHERE model=?", (bc.MODEL,)).fetchone()[0], len(picked))
        self.assertEqual(bc.publish(db, today=bc.datetime.date(2026, 12, 3))["T2"], 0, "two nights are not enough")
        self.assertEqual(bc.feed_entries("T2"), [])
        db.close()


if __name__ == "__main__":
    unittest.main()
