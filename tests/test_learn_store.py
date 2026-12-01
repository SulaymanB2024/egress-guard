"""Shared learning store: schema, observation merging, label history and learned feeds."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn import store  # noqa: E402


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = patch.dict(os.environ, {"EGRESS_LEARN_DB": str(Path(self.dir.name) / "learn.sqlite3")})
        env.start()
        self.addCleanup(env.stop)
        self.db = store.connect()
        self.addCleanup(self.db.close)

    def test_wal_and_private_file(self):
        self.assertEqual(self.db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(oct(store.db_path().stat().st_mode & 0o777), "0o600")

    def test_observations_add_counts_and_merge_features(self):
        row = {"day": "2026-12-01", "layer": "browser", "actor": "news.example", "host": "T.Tracker.Example", "count": 2,
               "features": {"types": {"ping": 2}, "cookie_id": 1}}
        store.add_observations(self.db, [row, {**row, "count": 3, "blocked": 1, "features": {"types": {"ping": 1, "image": 2}}}])
        count, blocked, features = self.db.execute("SELECT count, blocked, features FROM observations").fetchone()
        self.assertEqual((count, blocked), (5, 1))
        self.assertEqual(json.loads(features), {"types": {"ping": 3, "image": 2}, "cookie_id": 1})
        with self.assertRaises(ValueError):
            store.add_observations(self.db, [{**row, "layer": "kernel"}])
        timed = {"day": "2026-12-01", "layer": "proxy", "actor": "RobloxPlayer", "host": "ecsv2.roblox.com", "count": 1}
        store.add_observations(self.db, [{**timed, "features": {"first_ts_min": 50, "last_ts_max": 60, "bursts": 1}},
                                         {**timed, "features": {"first_ts_min": 40, "last_ts_max": 55, "bursts": 2}}])
        merged = json.loads(self.db.execute("SELECT features FROM observations WHERE actor='RobloxPlayer'").fetchone()[0])
        self.assertEqual(merged, {"first_ts_min": 40, "last_ts_max": 60, "bursts": 3})

    def test_first_snapshot_is_baseline_then_changes_are_dated(self):
        r1 = store.record_snapshot(self.db, "easyprivacy", "tracker", ["a.example", "b.example", "# comment"], date="2026-12-01")
        self.assertEqual((r1["baseline"], r1["added"], r1["entries"]), (True, 0, 2))
        r2 = store.record_snapshot(self.db, "easyprivacy", "tracker", ["b.example", "c.example"], date="2026-12-02")
        self.assertEqual((r2["baseline"], r2["added"], r2["removed"]), (False, 1, 1))
        rows = self.db.execute("SELECT date, domain, change FROM list_changes ORDER BY date, domain").fetchall()
        self.assertEqual(rows, [("2026-12-02", "a.example", "remove"), ("2026-12-02", "c.example", "add")])
        self.assertEqual(store.baseline("easyprivacy"), {"a.example", "b.example"}, "the baseline lives in a file, not in rows")
        with self.assertRaises(ValueError):
            store.record_snapshot(self.db, "x", "nonsense", [])

    def test_feedback_validates_signal(self):
        store.add_feedback(self.db, "browser", "cdn.example", "undo", site="shop.example")
        self.assertEqual(self.db.execute("SELECT signal FROM feedback").fetchone()[0], "undo")
        with self.assertRaises(ValueError):
            store.add_feedback(self.db, "browser", "cdn.example", "maybe")

    def test_feeds_publish_atomically_and_honour_the_kill_switch(self):
        store.write_feed("dns", "T3", ["B.example", "a.example", " "], model="domain-gbm@1", why="score >= 0.995")
        self.assertEqual(store.read_feed("dns", "T3"), {"a.example", "b.example"})
        (store.feeds_dir() / "OFF").touch()
        self.assertEqual(store.read_feed("dns", "T3"), set())
        self.assertEqual(store.read_feed("browser", "T2"), set())
        with self.assertRaises(ValueError):
            store.write_feed("dns", "T9", [], model="x")


if __name__ == "__main__":
    unittest.main()
