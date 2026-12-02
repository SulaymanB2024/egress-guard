"""History as files, and the store's safety rails: read-only connections, free-space guard, chunked writes."""
import sqlite3
import unittest
from unittest.mock import patch

from learn_support import LearnCase
from learn import labels, snapshots, store


class SeriesTest(LearnCase):
    def setUp(self):
        super().setUp()
        self.series = snapshots.Series("hist:feed")
        self.series.write("2026-01-01", ["a.example", "b.example", "c.example"])
        self.series.write("2026-02-01", ["a.example", "c.example", "d.example"])
        self.series.write("2026-03-01", ["a.example", "d.example", "e.example", "b.example"])

    def test_dates_lookup_and_membership(self):
        self.assertEqual(self.series.dates(), ["2026-01-01", "2026-02-01", "2026-03-01"])
        self.assertEqual(self.series.at("2026-01-31"), "2026-01-01")
        self.assertIsNone(self.series.at("2025-12-31"))
        self.assertEqual(self.series.previous("2026-02-01"), "2026-01-01")
        self.assertEqual(self.series.membership("2026-02-15"), {"a.example", "c.example", "d.example"})
        with self.assertRaises(ValueError):
            self.series.membership("2025-12-31")
        self.assertGreater(self.series.size(), 0)
        self.assertFalse(snapshots.Series("hist:none").exists())

    def test_writes_go_forward_only_and_overwrite_the_same_date(self):
        with self.assertRaises(ValueError):
            self.series.write("2026-01-15", ["x.example"])
        self.series.write("2026-03-01", ["only.example"])
        self.assertEqual(self.series.names("2026-03-01"), {"only.example"})

    def test_diffs_are_dated_to_the_later_snapshot_and_carry_the_earlier_one(self):
        diffs = list(self.series.diffs("2026-01-01", "2026-03-01"))
        self.assertEqual([(b, d, set(a), set(r)) for b, d, a, r in diffs],
                         [("2026-01-01", "2026-02-01", {"d.example"}, {"b.example"}), ("2026-02-01", "2026-03-01", {"e.example", "b.example"}, {"c.example"})])
        self.assertEqual([d for _, d, _, _ in self.series.diffs("2026-02-01", "2026-03-01")], ["2026-03-01"])

    def test_events_follow_each_domain_through_the_snapshots(self):
        baseline, events = self.series.events(["b.example", "d.example", "never.example", "a.example"])
        self.assertEqual(baseline, {"b.example": True, "d.example": False, "never.example": False, "a.example": True})
        self.assertEqual(events["b.example"], [("2026-02-01", -1, "2026-01-01"), ("2026-03-01", 1, "2026-02-01")])
        self.assertEqual(events["d.example"], [("2026-02-01", 1, "2026-01-01")])
        self.assertNotIn("a.example", events)
        self.assertNotIn("never.example", events)

    def test_hashes_are_sorted_and_cached_within_budget(self):
        h = self.series.hashes("2026-01-01")
        self.assertEqual(list(h), sorted(h))
        self.assertEqual(len(h), 3)
        with patch.object(snapshots, "_HASH_BUDGET", 4):
            snapshots.CACHE.clear()
            for d in self.series.dates():
                self.series.hashes(d)
            self.assertLessEqual(len(snapshots.CACHE.hashes), 2)


class StoreRailsTest(LearnCase):
    def test_readonly_connection_reads_but_cannot_write(self):
        self.snap("l1", "tracker", "2026-01-01", ["a.example"])
        ro = store.connect_readonly()
        self.addCleanup(ro.close)
        self.assertEqual(ro.execute("SELECT source FROM list_sources").fetchall(), [("l1",)])
        with self.assertRaises(sqlite3.OperationalError):
            ro.execute("INSERT INTO metrics VALUES('2026-01-01', 'x', 1)")
        self.snap("l1", "tracker", "2026-01-02", ["a.example", "b.example"])
        idx = labels.Labels(ro).index(["b.example", "a.example"], ["l1"])  # temp tables work on a read-only connection
        self.assertTrue(idx.listed("b.example", "2026-01-02"))
        self.assertFalse(ro.in_transaction, "no transaction is left open to pin the write-ahead log")

    def test_free_space_guard(self):
        self.assertGreater(store.free_gb(), 0)
        self.assertGreater(store.require_free(0.001, "a test"), 0)
        with self.assertRaises(RuntimeError) as caught:
            store.require_free(10 ** 9, "a big job")
        self.assertIn("a big job", str(caught.exception))

    def test_connect_limits_the_write_ahead_log(self):
        self.assertEqual(self.db.execute("PRAGMA journal_size_limit").fetchone()[0], 268435456)

    def test_big_snapshots_are_written_in_small_commits(self):
        self.snap("l1", "tracker", "2026-01-01", [f"a{i}.example" for i in range(10)])
        with patch.object(store, "CHUNK", 3):
            result = store.record_snapshot(self.db, "l1", "tracker", [f"b{i}.example" for i in range(10)], date="2026-01-02")
        self.assertEqual((result["added"], result["removed"]), (10, 10))
        self.assertEqual(self.db.execute("SELECT count(*) FROM list_changes").fetchone()[0], 20)  # chunking is invisible to readers
        self.assertEqual(store.snapshot_dates(self.db, "l1"), ["2026-01-01", "2026-01-02"])


if __name__ == "__main__":
    unittest.main()
