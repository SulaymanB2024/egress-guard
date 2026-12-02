"""Backtest harness: time-split test sets, fixed-FPR thresholds, lead days with date bounds, baselines, no leakage."""
import math
import unittest
import zlib

from learn_support import LearnCase
from learn import backtest


class Oracle:
    """Flags named domains from a given date on: a stand-in for a model that learned something early."""
    name = "oracle"

    def __init__(self, flag_from):
        self.flag_from = flag_from
        self.trained_on = []

    def fit(self, train):
        self.trained_on.append(train)

    def __call__(self, domain, as_of):
        return 1.0 if as_of >= self.flag_from.get(domain, "9999") else 0.0


class HelpersTest(unittest.TestCase):
    def test_percentile_and_lead_summary(self):
        self.assertEqual(backtest.percentile([1, 2, 3, 4, 5], 0.5), 3)
        self.assertEqual(backtest.percentile([10, 20], 0.1), 11)
        self.assertIsNone(backtest.percentile([], 0.5))
        s = backtest.lead_summary([10, 20, 30, 40, 50])
        self.assertEqual((s["n"], s["median"], s["p10"], s["p90"], s["mean"]), (5, 30, 14, 46, 30))
        self.assertEqual(backtest.lead_summary([])["median"], None)

    def test_threshold_allows_at_most_the_target_share(self):
        scores = [i / 100 for i in range(100)]
        tau = backtest.threshold(scores, 0.05)
        self.assertEqual(sum(s > tau for s in scores), 5)
        self.assertEqual(backtest.threshold([0.0] * 50, 0.01), 0.0)  # ties are never flagged
        self.assertEqual(backtest.threshold([0.2, 0.9], 1.0), -math.inf)

    def test_grid_and_auto_dates(self):
        self.assertEqual(backtest.grid("2026-01-01", "2026-01-15", 7), ["2026-01-01", "2026-01-08", "2026-01-15"])
        self.assertEqual(backtest.auto_dates("2026-01-01", "2026-04-15", 90), ["2026-01-01"])
        self.assertEqual(backtest.auto_dates("2026-01-01", "2026-06-01", 60), ["2026-01-01", "2026-01-31", "2026-03-02", "2026-04-01"])
        snaps = ["2026-01-01", "2026-01-20", "2026-02-15", "2026-04-01", "2026-06-01"]
        # nominal dates 01-01, 01-31, 03-02: each moves to the next snapshot, and none repeats
        self.assertEqual(backtest.auto_dates("2026-01-01", "2026-06-01", 60, 30, snaps), ["2026-01-01", "2026-02-15", "2026-04-01"])


class BacktestTest(LearnCase):
    def setUp(self):
        super().setUp()
        self.build_history()

    def run_bt(self, scorers=None, **kw):
        kw.setdefault("dates", ["2026-01-01"])
        return backtest.run(scorers or {}, target=[self.t1], horizon=90, step=7, **kw)

    def test_test_set_is_what_the_target_added_after_D_minus_bulk_imports(self):
        result = self.run_bt()
        d = result["dates"][0]
        self.assertEqual((d["positives_at_D"], d["added_in_window"], d["test"]), (10, 8, 3))
        self.assertEqual(d["excluded"], {"bulk": 5})
        self.assertEqual((d["test_owners"], d["novel_owner_test"]), (3, 2))  # bad.example already had listed hosts
        self.assertEqual(d["window_end"], "2026-04-01")
        self.assertEqual(d["hard_negatives"], {"excepted": 2, "retracted": 1})  # f0 was listed on D and dropped on 02-01; two allowlist exceptions
        self.assertEqual(set(result["pooled"]), {"union_of_other_lists", "same_owner_siblings"})
        self.assertIn("newly_registered_14d (no registrations table or NRD data yet)", result["unavailable"][0])

    def test_an_early_flag_gives_lead_days_and_the_conservative_bound_is_stricter(self):
        # x1abc is added 01-15 (first seen on that snapshot, after the 01-01 one); flagged from the 01-08 grid date: 7 days of lead.
        # late.other is added 02-01 (after 01-15); flagged from the 01-08 grid date: 24 days, and 7 days before 01-15 as a lower bound.
        oracle = Oracle({"x1abc.newowner.test": "2026-01-05", "late.other.test": "2026-01-02"})
        result = self.run_bt({"oracle": oracle})
        p = result["pooled"]["oracle"]
        self.assertEqual((p["test"], p["recall"]), (3, round(2 / 3, 4)))
        self.assertEqual(p["lead_days"]["n"], 2)
        self.assertEqual(p["lead_days"]["median"], 15.5)  # (7 + 24) / 2
        self.assertEqual(p["lead_days_conservative"]["n"], 1)
        self.assertEqual(p["lead_days_conservative"]["median"], 7)
        self.assertEqual(p["owner_recall"], round(2 / 3, 4))
        self.assertEqual(p["novel_owner"]["recall"], 1.0)
        self.assertEqual(p["fpr"], 0.0)
        self.assertEqual(result["dates"][0]["scorers"]["oracle"]["hard_negative_flag_rate"], {"excepted": 0.0, "retracted": 0.0})

    def test_a_domain_cannot_be_flagged_before_it_is_visible(self):
        oracle = Oracle({"x1abc.newowner.test": "2026-01-02", "late.other.test": "2026-01-02"})
        free = self.run_bt({"oracle": oracle})
        self.assertEqual(free["pooled"]["oracle"]["lead_days"]["n"], 2)
        self.assertIn("assumed visible", free["visibility"])
        late = self.run_bt({"oracle": oracle}, visible=lambda d: "2026-01-10" if d.startswith("x1abc") else None)
        p = late["pooled"]["oracle"]
        self.assertEqual(p["lead_days"]["n"], 1)  # x1abc is only visible from 01-10 and listed on 01-15: no grid date in between
        self.assertEqual(late["visibility"], "registration dates")

    def test_fit_sees_only_labels_known_on_D(self):
        oracle = Oracle({})
        self.run_bt({"oracle": oracle}, dates=["2026-01-15", "2026-02-01"])
        first, second = oracle.trained_on
        self.assertEqual(first.as_of, "2026-01-15")
        self.assertIn("c.bad.example", first.positives)
        self.assertNotIn("late.other.test", first.positives)
        self.assertNotIn("bulk0.imp.test", second.positives)
        self.assertEqual(set(first.hard_negatives), {"fine.allow.test"})
        self.assertEqual(set(second.hard_negatives), {"fine.allow.test", "f0.filler.example"})
        self.assertTrue(set(first.benign).isdisjoint(set(first.positives)))
        self.assertGreater(len(first.benign), 100)

    def test_benign_halves_never_share_an_owner(self):
        seen = {}

        class Spy:
            name = "spy"

            def fit(self, train):
                seen["train"] = set(train.benign)

            def __call__(self, domain, as_of):
                seen.setdefault("scored", set()).add(domain)
                return 0.0
        self.run_bt({"spy": Spy()})
        from learn import names
        scored_owners = {names.registrable(d) for d in seen["scored"] if d.startswith("b") and d.endswith(".test")}
        train_owners = {names.registrable(d) for d in seen["train"]}
        self.assertEqual(scored_owners & train_owners, set())
        self.assertTrue(seen["train"] and scored_owners)

    def test_realized_fpr_never_exceeds_the_target(self):
        noise = lambda domain, as_of: (zlib.crc32(f"{domain}{as_of}".encode()) % 1000) / 1000  # noqa: E731
        noise.name = "noise"
        with self.db:
            self.db.execute("DELETE FROM benign")
        self.add_benign([f"n{i}.owner{i}.test" for i in range(600)])
        result = self.run_bt({"noise": noise}, fpr=0.1)
        d = result["dates"][0]["scorers"]["noise"]
        self.assertGreater(d["fpr"], 0)
        self.assertLessEqual(d["fpr"], 0.1)

    def test_baselines(self):
        result = self.run_bt()
        union = result["pooled"]["union_of_other_lists"]
        # o1 shows late.other.test on its 01-20 snapshot and had not on 01-01, so it may have listed it from 01-02: the baseline is credited
        # from the first grid date after that (01-08), 24 days before t1 adds it on 02-01 (without the benefit of the doubt: 01-22, 10 days).
        self.assertEqual((union["lead_days"]["n"], union["lead_days"]["median"]), (1, 24))
        self.assertEqual(union["fpr"], 0.0)
        siblings = result["pooled"]["same_owner_siblings"]
        # c.bad.example shares an owner with two listed hosts, so it is flagged on D itself, 14 days before its 01-15 listing.
        self.assertEqual((siblings["lead_days"]["n"], siblings["lead_days"]["median"]), (1, 14))
        self.assertEqual(siblings["novel_owner"]["recall"], 0.0)

    def test_newly_registered_baseline_runs_when_registrations_exist(self):
        self.db.execute("CREATE TABLE registrations(domain TEXT PRIMARY KEY, registered TEXT)")
        self.db.executemany("INSERT INTO registrations VALUES(?,?)", [("newowner.test", "2025-12-28"), ("other.test", "2020-01-01")])
        self.db.commit()
        result = self.run_bt()
        nrd = result["pooled"]["newly_registered_14d"]
        self.assertEqual(result["unavailable"], [])
        self.assertEqual(nrd["lead_days"]["n"], 1)  # newowner.test is 4 days old on D, 11 on 01-08, past 14 days on 01-15
        self.assertEqual(nrd["lead_days"]["median"], 14)

    def test_dates_outside_the_history_are_rejected_and_short_windows_skipped(self):
        with self.assertRaises(ValueError):
            self.run_bt(dates=["2025-12-01"])
        result = self.run_bt(dates=["2026-04-01"])
        self.assertEqual(result["dates"], [])
        with self.assertRaises(ValueError):
            backtest.run({}, target=["nope"], dates=["2026-01-01"])
        with self.db:
            self.db.execute("DELETE FROM benign")
        with self.assertRaises(RuntimeError):  # no benign set: a threshold cannot be set, so nothing is reported
            self.run_bt()

    def test_report_and_save_round_trip(self):
        result = self.run_bt({"oracle": Oracle({"x1abc.newowner.test": "2026-01-05"})})
        text = backtest.format_report(result)
        self.assertIn("oracle", text)
        self.assertIn("union_of_other_lists", text)
        path = backtest.save(result, self.dir.name)
        self.assertEqual(__import__("json").loads(path.read_text())["targets"], [self.t1])


class BacktestHistoryTest(BacktestTest):
    """The same scenarios with the sources kept as snapshot files."""
    P = "hist:"


if __name__ == "__main__":
    unittest.main()
