"""Weekly numbers and the HTML report."""
import io
import json
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

from learn_support import LearnCase
from learn import metrics, store

DAY = "2026-12-01"


def ts(day, hour=12):
    y, m, d = map(int, day.split("-"))
    return datetime(y, m, d, hour).timestamp()


class MetricsTest(LearnCase):
    def setUp(self):
        super().setUp()
        self.snap("l1", "tracker", "2026-11-20", ["listed.example", "inbaseline.example"])
        self.snap("l1", "tracker", "2026-11-28", ["listed.example", "inbaseline.example", "promo1.example"])
        obs = lambda host, count, blocked, features, day="2026-11-29", layer="browser", actor="news.example": {  # noqa: E731
            "day": day, "layer": layer, "actor": actor, "host": host, "site": actor, "count": count, "blocked": blocked, "features": features}
        store.add_observations(self.db, [
            obs("tracker.example", 10, 0, {"cookie_id": 4}), obs("tracker.example", 5, 0, {"cookie_id": 1}, actor="shop.example"),
            obs("listed.example", 5, 0, {"cookie_id": 3}), obs("sub.listed.example", 5, 0, {"ids": 3}),
            obs("allblocked.example", 3, 3, {"ids": 2}), obs("quiet.example", 9, 0, {"types": {"image": 9}}),
            obs("old.example", 4, 0, {"cookie_id": 1}, day="2026-11-01"),
            obs("evil\"><script>x</script>.example", 2, 0, {"cookie_id": 2}),
            obs("resolver.example", 100, 20, None, layer="dns", actor="mac")])
        store.add_feedback(self.db, "browser", "cdn.example", "undo", ts=ts("2026-11-30"))
        store.add_feedback(self.db, "browser", "cdn.example", "undo", ts=ts("2026-12-01"))
        store.add_feedback(self.db, "dns", "x.example", "allow", ts=ts("2026-11-28"))
        store.add_feedback(self.db, "dns", "x.example", "allow", ts=ts("2026-10-01"))
        with self.db:
            self.db.executemany("INSERT INTO promotions(ts, host, layer, tier, action, model, why) VALUES(?,?,?,?,?,?,?)", [
                (ts("2026-11-25"), "promo1.example", "dns", "T3", "promote", "m", ""), (ts("2026-11-25"), "inbaseline.example", "dns", "T3", "promote", "m", ""),
                (ts("2026-11-25"), "never.example", "dns", "T3", "promote", "m", ""), (ts("2026-11-25"), "gone.example", "dns", "T3", "promote", "m", ""),
                (ts("2026-11-26"), "gone.example", "dns", "T3", "demote", "m", "undo")])

    def test_identifier_counting(self):
        self.assertEqual(metrics.identifiers({"cookie_id": 2, "id_params": 1, "visitor_id": 3, "types": {"x": 1}, "ids": True}), 6)
        self.assertEqual(metrics.identifiers(None), 0)

    def test_collect_numbers(self):
        data = metrics.collect(self.db, DAY)
        through = data["through"]
        self.assertEqual(through["hosts"], 2)  # tracker.example and the script-named host; listed, parent-listed, all-blocked and old rows do not count
        self.assertEqual(through["requests"], 17)
        self.assertEqual(through["top"][0]["host"], "tracker.example")
        self.assertEqual((through["top"][0]["requests"], through["top"][0]["identifiers"], through["top"][0]["actors"]), (15, 5, 2))
        self.assertEqual(data["layers"]["dns"], {"requests": 100, "blocks": 20})
        self.assertEqual(data["feedback"]["undo"], 2)
        self.assertEqual(data["feedback"]["allow"], 1)
        lead = data["lead"]
        self.assertEqual((lead["hosts"], lead["listed_later"], lead["already_listed"], lead["not_listed_yet"]), (3, 1, 1, 1))
        self.assertEqual(lead["median_days"], 3)  # promoted 11-25, listed on the 11-28 snapshot
        labels_ = {h["source"]: h for h in data["labels"]}
        self.assertEqual((labels_["l1"]["added"], labels_["l1"]["removed"], labels_["l1"]["entries"]), (1, 0, 3))
        self.assertEqual(data["values"]["weekly.unlisted_identifier_hosts"], 2)
        self.assertEqual(data["values"]["weekly.promoted.lead_median_days"], 3)

    def test_metrics_rows_are_replaced_not_duplicated_and_trend_reads_weeks(self):
        metrics.write_metrics(self.db, metrics.collect(self.db, DAY))
        metrics.write_metrics(self.db, metrics.collect(self.db, DAY))
        self.assertEqual(self.db.execute("SELECT count(*) FROM metrics WHERE name='weekly.blocks.dns'").fetchone()[0], 1)
        weeks = metrics.trend(self.db, "weekly.unlisted_identifier_hosts", DAY, weeks=3)
        self.assertEqual(weeks, [("2026-11-17", None), ("2026-11-24", None), (DAY, 2.0)])

    def test_report_escapes_untrusted_names_and_is_self_contained(self):
        page = metrics.render(self.db, metrics.collect(self.db, DAY), None)
        self.assertNotIn("<script", page.lower())
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertIn("No backtest saved yet", page)
        self.assertIn("tracker.example", page)

    def test_report_shows_a_saved_backtest_with_both_lead_bounds(self):
        result = {"targets": ["hist:x"], "horizon_days": 90, "fpr_target": 0.01, "benign_set": "tranco-stable", "dates": [1, 2], "_file": "bt.json", "unavailable": ["newly_registered_14d (no data)"],
                  "pooled": {"union_of_other_lists": {"test": 120, "recall": 0.25, "recall_conservative": 0.08, "fpr": 0.0, "owner_recall": 0.2,
                                                       "lead_days": {"median": 31.5, "p10": 7, "n": 30}, "lead_days_conservative": {"median": 14, "p10": 2, "n": 10},
                                                       "novel_owner": {"n": 40, "recall": 0.1, "lead_days": {"median": None}}}}}
        page = metrics.render(self.db, metrics.collect(self.db, DAY), [result])
        self.assertIn("union_of_other_lists", page)
        self.assertIn("32 / 7", page)  # lead median / p10, whole days
        self.assertIn("14 / 2", page)  # the conservative bound beside it
        self.assertIn("8.0%", page)  # and the share of domains it still counts
        self.assertIn("Not available: newly_registered_14d", page)

    def test_latest_backtests_pick_the_newest_readable_file_per_target(self):
        directory = Path(self.dir.name) / "backtests"
        directory.mkdir()
        (directory / "20260101T000000-a.json").write_text(json.dumps({"targets": ["old"]}))
        (directory / "20260201T000000-b.json").write_text(json.dumps({"targets": ["old"], "n": 2}))
        (directory / "20260202T000000-d.json").write_text(json.dumps({"targets": ["other"]}))
        (directory / "20260301T000000-c.json").write_text("not json")
        found = metrics.latest_backtests(directory)
        self.assertEqual([(r["targets"], r.get("n")) for r in found], [(["other"], None), (["old"], 2)])
        self.assertEqual(metrics.latest_backtests(Path(self.dir.name) / "missing"), [])

    def test_main_writes_metrics_and_report_and_runs_empty(self):
        report = Path(self.dir.name) / "out" / "report.html"
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(metrics.main(["--day", DAY, "--report", str(report)]), 0)
        self.assertTrue(report.exists())
        self.assertEqual(oct(report.stat().st_mode & 0o777), "0o600")
        self.assertGreater(self.db.execute("SELECT count(*) FROM metrics WHERE day=?", (DAY,)).fetchone()[0], 10)
        self.assertIn("unlisted hosts with identifiers 2", out.getvalue())

    def test_an_empty_store_reports_calmly(self):
        empty = Path(self.dir.name) / "empty.sqlite3"
        db = store.connect(empty)
        try:
            data = metrics.collect(db, DAY)
            page = metrics.render(db, data, None)
        finally:
            db.close()
        self.assertEqual(data["through"]["hosts"], 0)
        self.assertIn("no layer is writing observations yet", page)
        self.assertIn("No host has been promoted yet", page)


if __name__ == "__main__":
    unittest.main()
