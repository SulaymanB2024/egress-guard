"""Dashboard totals must describe the same snapshot and calendar windows."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from egress_guard.insights import read_insights
from test_insights import NOW, TimeZoneCase, ledger


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "events.sqlite3"

    def test_aggregate_midday_creation_remains_partial_after_first_event(self):
        day = int(NOW) // 86400 * 86400
        ledger(self.path, "aggregate", [(day, "a.test", "blocked", "tracker", 2)], created=day + 600)
        result = read_insights(self.path, day + 86400)
        self.assertFalse(result["yesterday"]["complete"])
        self.assertEqual(result["yesterday"]["blocked"], 2)
        self.assertEqual([item["complete"] for item in result["daily"][-2:]], [False, True])

    def test_full_counts_through_snapshot_second_only(self):
        ledger(self.path, "full", [
            (NOW, "present.test", "blocked", "phishing"),
            (NOW + 1, "later.test", "blocked", "phishing"),
            (NOW + 86400, "tomorrow.test", "blocked", "phishing"),
        ])
        result = read_insights(self.path, NOW)
        self.assertEqual(result["today"]["blocked"], 1)
        self.assertEqual(result["daily"][-1]["blocked"], 1)
        self.assertEqual(result["hourly"][-1]["blocked"], 1)
        self.assertEqual([row["host"] for row in result["threats"]["recent"]], ["present.test"])
        self.check_windows(result)

    def test_yesterday_comparison_includes_the_same_second_as_today(self):
        ledger(self.path, "full", [
            (NOW, "example.test", "blocked", "tracker"),
            (NOW - 86400, "example.test", "blocked", "tracker"),
            (NOW - 86400 + 1, "example.test", "blocked", "tracker"),
        ])
        result = read_insights(self.path, NOW + .5)
        self.assertEqual(result["today"]["blocked"], 1)
        self.assertEqual(result["same_time_yesterday"]["blocked"], 1)
        self.assertEqual(result["yesterday"]["blocked"], 2)

    def test_future_rows_can_still_displace_older_events(self):
        ledger(self.path, "full", [
            (NOW, "present.test", "blocked", "phishing"),
            (NOW + 1, "later.test", "blocked", "phishing"),
        ])
        with patch("egress_guard.insights.MAX_EVENTS", 2):
            result = read_insights(self.path, NOW)
        self.assertTrue(result["coverage"]["capped"])
        self.assertFalse(result["yesterday"]["complete"])

    def test_aggregate_excludes_future_days(self):
        day = int(NOW) // 86400 * 86400
        ledger(self.path, "aggregate", [
            (day, "present.test", "blocked", "phishing", 1),
            (day + 86400, "tomorrow.test", "blocked", "phishing", 3),
        ])
        self.check_windows(read_insights(self.path, NOW))

    def check_windows(self, result):
        self.assertEqual(result["coverage"]["rows"], 1)
        for window in ("today", "week"):
            self.assertEqual(result["threats"][window], 1)
            self.assertEqual(sum(row["blocked"] for row in result["categories"][window]), 1)
            self.assertEqual([row["host"] for row in result["top_blocked"][window]], ["present.test"])


class HalfHourTransitionTest(TimeZoneCase):
    zone = "Australia/Lord_Howe"

    def test_hour_straddling_midnight_does_not_move_events_to_yesterday(self):
        ledger(self.path, "full", [
            (self.at(2026, 10, 3, 23, 55), "a.test", "allowed", "no-match"),
            (self.at(2026, 10, 4, 0, 5), "b.test", "blocked", "tracker"),
        ])
        result = read_insights(self.path, self.at(2026, 10, 4, 9))
        self.assertEqual([row["blocked"] for row in result["daily"][-2:]], [0, 1])
        self.assertEqual(result["yesterday"]["allowed"], 1)
        self.assertEqual(result["today"]["blocked"], 1)
        self.assertEqual(sum(row["blocked"] for row in result["categories"]["today"]), 1)
        self.assertEqual(sum(row["allowed"] + row["blocked"] for row in result["hourly"]), 2)
