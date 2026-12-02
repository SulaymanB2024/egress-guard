"""Point-in-time label history: membership, adds with date bounds, hard negatives, the benign set."""
import unittest

from learn_support import LearnCase
from learn import labels, store


class LabelsTest(LearnCase):
    def setUp(self):
        super().setUp()
        self.build_history()
        self.lab = labels.Labels(self.db)

    def test_snapshot_dates_are_kept_and_names_are_filesystem_safe(self):
        self.assertEqual(store.snapshot_dates(self.db, "t1"), ["2026-01-01", "2026-01-15", "2026-02-01", "2026-03-01", "2026-04-01"])
        self.snap("hist:x", "ad", "2026-01-01", ["a.example"])
        self.assertEqual(store.baseline("hist:x"), {"a.example"})
        self.assertTrue((store.learn_dir() / "snapshots" / "hist_x.baseline.txt.gz").exists())
        with self.assertRaises(ValueError):
            self.snap("hist:x", "ad", "2025-12-01", ["a.example"])  # history is recorded in order

    def test_stores_recorded_before_snapshot_dates_get_them_on_connect(self):
        with self.db:
            self.db.execute("DELETE FROM list_snapshots")
        db = store.connect()
        self.addCleanup(db.close)
        self.assertEqual(store.snapshot_dates(db, "t1"), ["2026-01-01", "2026-04-01"])  # the baseline and the last snapshot are all that was kept
        self.assertEqual(db.execute("SELECT entries FROM list_snapshots WHERE source='t1' AND date='2026-04-01'").fetchone()[0], 17)

    def test_membership_replays_changes_up_to_the_date(self):
        self.assertEqual(len(self.lab.membership("t1", "2026-01-01")), 10)
        self.assertIn("c.bad.example", self.lab.membership("t1", "2026-01-15"))
        self.assertNotIn("c.bad.example", self.lab.membership("t1", "2026-01-14"))
        feb = self.lab.membership("t1", "2026-02-01")
        self.assertIn("late.other.test", feb)
        self.assertNotIn("f0.filler.example", feb)
        with self.assertRaises(ValueError):
            self.lab.membership("t1", "2025-12-31")  # before the baseline there is no answer, not "unlisted"

    def test_adds_carry_the_snapshot_before_as_a_lower_bound(self):
        adds = self.lab.adds(["t1"], "2026-01-01", "2026-04-01")
        self.assertEqual(set(adds), {"c.bad.example", "x1abc.newowner.test", "late.other.test", *[f"bulk{i}.imp.test" for i in range(5)]})
        late = adds["late.other.test"]
        self.assertEqual((late.date, late.after, late.source), ("2026-02-01", "2026-01-15", "t1"))
        self.assertAlmostEqual(late.batch, 1 / 12)  # one add on a 12-name list
        self.assertGreater(adds["bulk0.imp.test"].batch, 0.25)
        self.assertEqual(set(self.lab.adds(["t1"], "2026-02-01", "2026-04-01")), {f"bulk{i}.imp.test" for i in range(5)})

    def test_index_answers_listed_on_any_date(self):
        idx = self.lab.index(["late.other.test", "a1.bad.example", "f0.filler.example", "nothing.example"], ["t1", "o1"])
        self.assertEqual(idx.listed_in("late.other.test", "2026-01-25"), ["o1"])
        self.assertEqual(sorted(idx.listed_in("late.other.test", "2026-02-02")), ["o1", "t1"])
        self.assertTrue(idx.listed("f0.filler.example", "2026-01-31"))
        self.assertFalse(idx.listed("f0.filler.example", "2026-02-01"))
        self.assertTrue(idx.listed("a1.bad.example", "2026-03-01"))
        self.assertFalse(idx.listed("nothing.example", "2026-03-01"))
        self.assertFalse(idx.listed("late.other.test", "2025-12-01"), "a source answers nothing before its baseline")
        self.assertEqual(idx.first_listed_after("late.other.test", "2026-01-01"), "2026-01-20")
        # o1 shows the name on its 01-20 snapshot; its previous snapshot was 01-01, so it may have been listed any time after that
        self.assertFalse(idx.listed_in("late.other.test", "2026-01-10"))
        self.assertEqual(idx.listed_in("late.other.test", "2026-01-10", early=True), ["o1"])
        self.assertFalse(idx.listed_in("late.other.test", "2026-01-01", early=True), "it began after the 01-01 snapshot, not on it")

    def test_hard_negatives_are_removals_and_exceptions_known_by_the_date(self):
        before = self.lab.hard_negatives("2026-01-31")
        self.assertEqual({d: h.reason for d, h in before.items()}, {"fine.allow.test": "excepted"})
        later = self.lab.hard_negatives("2026-03-01")
        self.assertEqual({d: h.reason for d, h in later.items()},
                         {"f0.filler.example": "removed", "fine.allow.test": "excepted", "ok.allow.test": "excepted"})
        self.assertEqual(later["f0.filler.example"].date, "2026-02-01")
        self.snap("t1", "mixed", "2026-05-01", ["f0.filler.example"])  # relisted: no longer a negative
        self.assertNotIn("f0.filler.example", labels.Labels(self.db).hard_negatives("2026-05-01"))

    def test_removals_from_threat_feeds_are_not_negatives_unless_asked(self):
        self.snap("m1", "malware", "2026-01-01", ["dead.threat.test", "alive.threat.test"])
        self.snap("m1", "malware", "2026-02-01", ["alive.threat.test"])
        lab = labels.Labels(self.db)
        self.assertNotIn("dead.threat.test", lab.hard_negatives("2026-03-01"))
        self.assertIn("dead.threat.test", lab.hard_negatives("2026-03-01", removal_kinds=("tracker", "ad", "mixed", "malware")))

    def test_retracted_are_names_a_list_carried_on_a_date_and_dropped_for_good(self):
        start = self.lab.membership("t1", "2026-01-01")
        self.assertEqual(self.lab.retracted(["t1"], "2026-01-01", "2026-04-01", start), {"f0.filler.example": "2026-02-01"})
        self.assertEqual(self.lab.retracted(["t1"], "2026-02-01", "2026-04-01", start), {})

    def test_benign_set_and_resolution(self):
        benign = self.lab.benign()
        self.assertEqual(len(benign), 400)
        self.assertEqual(benign["b0.benign0.test"], (1.0, False))
        self.assertEqual(self.lab.resolution_days("t1"), 22.5)  # gaps of 14, 17, 28 and 31 days
        self.assertIn("t1", self.lab.sources(kinds=("mixed",)))
        self.assertNotIn("t1-allow", self.lab.sources(exclude_kinds=("benign",)))
        self.assertIn("late.other.test", self.lab.ever_listed(["o1"]))


if __name__ == "__main__":
    unittest.main()
