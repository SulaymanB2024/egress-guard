"""Offline review tests using synthetic decisions and reserved example names."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import random
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import dashboard_insights as insights
from domain_rollups import SCHEMA, store_window


class Catalog:
    def source(self):
        return {"state": "fresh", "provider": "Fixture"}

    def lookup(self, host):
        if host.startswith("unknown"):
            return {"owner": None, "classification": "unknown", "reason": "unmatched"}
        if host.startswith("private"):
            return {"owner": None, "classification": "unknown", "reason": "invalid_or_private_host"}
        return {"owner": host.split(".")[1], "matched_domain": host,
                "classification": "owner_only" if host.startswith("content") else "listed_tracker"}


class TrackerSummaryTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        self.now = 1_000_000
        self.db = sqlite3.connect(self.state / "ledger.sqlite3")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.view = self.new_view()

    def new_view(self):
        return insights.Insights(self.state, lambda host: None if host.startswith("hidden") else host,
                                 lambda *_: {"ready": True}, Catalog(), clock=lambda: self.now)

    def add(self, offset, rows, *, overflow=0, duration=60):
        counts = {(host, event, decision): n for host, event, decision, n in rows}
        self.assertEqual(len(counts), len(rows))
        end = self.now + offset
        store_window(self.db, (end - duration, end, 1, 1, counts, overflow), max_windows=10_080)

    def test_low_volume_pass_is_counted_beyond_two_thousand_busier_hosts(self):
        rows = [(f"unknown{i}.service.example", "tls_handshake", "passed", 2) for i in range(2001)]
        rows += [("hidden.owner.example", "tls_handshake", "passed", 50),
                 ("content.owner.example", "http_request", "passed", 10),
                 ("private.owner.example", "tls_handshake", "passed", 8),
                 ("rare.owner.example", "http_request", "passed", 1)]
        self.add(0, rows, overflow=7)
        review = self.view.intelligence(24)
        self.assertEqual(review["state"], "available")
        self.assertEqual(review["totals"]["allowed"], 1)
        self.assertEqual(review["totals"]["other"], 4020)
        self.assertEqual(review["totals"]["owner_known"], 11)
        self.assertEqual(review["owners"][0]["domains"][0]["host"], "rare.owner.example")
        self.assertEqual(len(review["unattributed"]), 12)
        self.assertNotIn("private.owner.example", json.dumps(review))
        self.assertNotIn("hidden.owner.example", json.dumps(review))
        coverage = review["coverage"]
        self.assertEqual(coverage["domains_recorded"], 2005)
        self.assertEqual(coverage["domains_analyzed"], 2004)
        self.assertEqual(coverage["events_analyzed"], 4021)
        self.assertEqual(coverage["events_recorded"], 4071)
        self.assertEqual(coverage["hidden_events"], 50)
        self.assertEqual(coverage["overflow_events"], 7)
        self.assertFalse(coverage["truncated"])

    def test_passed_leaders_and_busy_blocked_groups_survive_the_display_budget(self):
        rows = [(f"d{d}.busy{o}.example", "tls_handshake", "blocked", 1000 - o)
                for d in range(21) for o in range(20)]
        rows += [(f"d{d}.ordinary{o}.example", "http_request", "passed", 10)
                 for d in range(20) for o in range(50)]
        rows += [(f"best{i}.leader{i}.example", "tls_handshake", "passed", 100 - i) for i in range(5)]
        rows += [("rare.busy0.example", "http_request", "passed", 90)]
        self.add(0, rows)
        review = self.view.intelligence()
        coverage = review["coverage"]
        groups = {row["owner"]: row for row in review["owners"]}
        domains = [domain for owner in groups.values() for domain in owner["domains"]]
        self.assertTrue({f"busy{i}" for i in range(20)} <= set(groups))
        self.assertTrue({f"leader{i}" for i in range(5)} <= set(groups))
        self.assertEqual(groups["busy0"]["domains"][0]["host"], "rare.busy0.example")
        self.assertEqual(groups["busy0"]["domains_count"], 22)
        self.assertEqual(groups["busy0"]["blocked"], 21_000)
        self.assertTrue(all(1 <= len(row["domains"]) <= 20 for row in review["owners"]))
        self.assertLessEqual(len(groups), 64)
        self.assertLessEqual(len(groups) + len(domains), 420)
        self.assertEqual(coverage["tracker_domains_total"], len(rows))
        self.assertEqual(coverage["tracker_domains_shown"], len(domains))
        self.assertTrue(coverage["truncated"])
        self.assertEqual(coverage["owners_total"], 75)
        self.assertEqual(coverage["owners_shown"], len(groups))
        for field in ("allowed", "blocked"):
            self.assertEqual(coverage[field + "_shown"], sum(d[field] for d in domains))
            self.assertLessEqual(coverage[field + "_shown"], review["totals"][field])
        self.assertEqual(review["totals"]["matched"], sum(row[-1] for row in rows))
        self.assertEqual(review["totals"]["allowed"], 10_580)

    def test_all_blocked_ties_are_deterministic_and_keep_high_volume_first(self):
        rows = [(f"d{i:02}.org.example", "http_request", "blocked", 8) for i in range(30)]
        rows.append(("z.org.example", "tls_handshake", "blocked", 9))
        self.add(0, rows)
        result = self.view.intelligence()
        self.assertEqual(result["totals"]["allowed"], 0)
        domains = result["owners"][0]["domains"]
        self.assertEqual([d["host"] for d in domains], ["z.org.example"] + [r[0] for r in rows[:19]])
        self.db.execute("DELETE FROM domain_counts")
        self.db.execute("DELETE FROM domain_windows")
        self.db.commit()
        random.Random(18).shuffle(rows)
        self.add(0, rows)
        self.assertEqual(self.new_view().intelligence()["owners"], result["owners"])

    def test_only_complete_windows_contribute_and_overlap_does_not_invent_a_gap(self):
        row = [("tracker.org.example", "tls_handshake", "passed", 1)]
        self.add(-3590, row)
        self.add(-300, row, duration=600)
        self.add(-400, row)
        self.add(-302, row)
        self.add(0, row)
        self.add(25, row)
        short = self.view.intelligence(1)
        self.assertEqual(short["totals"]["matched"], 4)
        self.assertEqual(short["coverage"]["gaps"], 1)
        self.assertEqual(short["window"]["to"], self.now)
        self.assertEqual(self.view.intelligence(168)["totals"]["matched"], 5)

    def test_totals_reconcile_per_window_even_if_corruption_cancels_out(self):
        self.add(-60, [("one.org.example", "tls_handshake", "passed", 2)])
        self.add(0, [("two.org.example", "tls_handshake", "blocked", 3)])
        with self.db:
            self.db.execute("UPDATE domain_windows SET recorded=5-recorded")
        review = self.view.intelligence()
        self.assertEqual(review["state"], "unavailable")
        self.assertFalse(review["available"])
        self.assertEqual(review["owners"], [])
        self.assertIsNone(review["totals"]["matched"])

    def test_bad_rows_and_oversized_snapshots_do_not_produce_partial_success(self):
        self.add(-60, [("one.org.example", "tls_handshake", "blocked", 2),
                       ("two.org.example", "http_request", "passed", 1)])
        self.add(0, [])
        for limit in ("MAX_DETAIL_ROWS", "MAX_KEYS_PER_WINDOW", "WINDOW_LIMIT"):
            with self.subTest(limit=limit), patch.object(insights, limit, 1):
                self.assertEqual(self.new_view().intelligence()["state"], "unavailable")
        for table, column, value in [
            ("domain_windows", "overflow", -1), ("domain_windows", "recorded", 3.1),
            ("domain_counts", "count", -1), ("domain_counts", "count", 1.5),
            ("domain_counts", "decision", "unknown"), ("domain_counts", "event", "other"),
        ]:
            with self.subTest(column=column, value=value):
                original = self.db.execute(f"SELECT rowid,{column} FROM {table}").fetchall()
                with self.db:
                    self.db.execute(f"UPDATE {table} SET {column}=?", (value,))
                self.assertEqual(self.new_view().intelligence()["state"], "unavailable")
                with self.db:
                    self.db.executemany(f"UPDATE {table} SET {column}=? WHERE rowid=?",
                                        [(old, key) for key, old in original])

    def test_commit_between_window_and_detail_reads_waits_for_next_snapshot(self):
        self.add(-60, [("first.org.example", "tls_handshake", "passed", 3)])
        writer_ran = []
        open_reader = self.view._database

        def interleave(query):
            if "FROM domain_counts" in query and not writer_ran:
                self.add(0, [("next.org.example", "tls_handshake", "passed", 19)])
                writer_ran.append(True)

        def reader(**options):
            db = open_reader(**options)
            db.set_trace_callback(interleave)
            return db

        with patch.object(self.view, "_database", reader):
            first = self.view.intelligence()
        self.assertTrue(writer_ran)
        self.assertEqual(first["coverage"]["events_recorded"], 3)
        self.assertEqual(first["totals"]["events"], 3)
        self.now += 16
        self.assertEqual(self.view.intelligence()["totals"]["events"], 22)

    def test_performance_reader_is_independent_and_identical_requests_share_one_scan(self):
        self.add(0, [("one.org.example", "http_request", "passed", 1)])
        started, resume = threading.Event(), threading.Event()
        original = self.view.host_filter

        def hold(host):
            started.set()
            resume.wait(5)
            return original(host)

        with ThreadPoolExecutor(max_workers=3) as pool, patch.object(self.view, "host_filter", side_effect=hold) as calls:
            try:
                first = pool.submit(self.view.intelligence)
                self.assertTrue(started.wait(3))
                second = pool.submit(self.view.intelligence)
                timing = pool.submit(self.view.performance)
                self.assertEqual(timing.result(timeout=2)["state"], "collecting")
            finally:
                resume.set()
            self.assertIs(first.result(), second.result())
            self.assertEqual(calls.call_count, 1)

    def test_missing_catalog_never_claims_zero_and_stale_catalog_stays_identified(self):
        self.add(0, [("tracker.org.example", "tls_handshake", "passed", 7)])
        with patch.object(self.view.attribution, "source", return_value={"state": "missing"}), \
                patch.object(self.view.attribution, "lookup", side_effect=AssertionError("missing catalog")):
            review = self.view.intelligence()
        self.assertFalse(review["available"])
        self.assertEqual(review["reason"], "attribution_unavailable")
        self.assertTrue(all(value is None for value in review["totals"].values()))
        self.assertEqual(review["coverage"]["events_recorded"], 7)
        self.assertNotIn("tracker.org.example", json.dumps(review))
        self.now += 16
        with patch.object(self.view.attribution, "source", return_value={"state": "stale"}):
            fresh_read = self.view.intelligence()
        self.assertTrue(fresh_read["available"])
        self.assertEqual(fresh_read["totals"]["allowed"], 7)
        self.assertEqual(fresh_read["sources"][0]["state"], "stale")

    def test_unevaluable_samples_are_distinct_from_real_zero_matches(self):
        for rows, overflow, measurable in [
            ([], 0, True),
            ([("unknown.org.example", "tls_handshake", "passed", 5)], 0, True),
            ([("hidden.org.example", "tls_handshake", "passed", 3)], 0, False),
            ([], 3, False),
        ]:
            with self.subTest(rows=rows, overflow=overflow):
                with self.db:
                    self.db.execute("DELETE FROM domain_counts")
                    self.db.execute("DELETE FROM domain_windows")
                self.add(0, rows, overflow=overflow)
                review = self.new_view().intelligence()
                self.assertEqual(review["available"], measurable)
                self.assertEqual(review["totals"]["matched"], 0 if measurable else None)
                if not measurable:
                    self.assertEqual(review["reason"], "no_eligible_decisions")
                    self.assertEqual(review["unattributed"], [])

    def test_declared_detail_loss_is_visible_even_when_window_count_still_agrees(self):
        self.add(0, [("tracker.org.example", "tls_handshake", "passed", 1),
                     ("unknown.org.example", "tls_handshake", "passed", 12)])
        with self.db:
            self.db.execute("DELETE FROM domain_counts WHERE host='tracker.org.example'")
            self.db.execute("UPDATE domain_counts SET count=13")
        result = self.view.intelligence()
        self.assertEqual(result["reason"], "recording_unavailable")
        self.assertIsNone(result["totals"]["matched"])
        self.assertEqual(result["owners"], [])

    def test_recorded_time_counts_disjoint_intervals_once_and_leaves_out_gaps(self):
        for end, duration in [(-120, 180), (-90, 150), (0, 60)]:
            self.add(end, [], duration=duration)
        short = self.view.intelligence(1)["coverage"]
        self.assertEqual(short["requested_seconds"], 3600)
        self.assertEqual(short["recorded_seconds"], 270)
        self.assertEqual(short["overlap_seconds"], 120)
        self.assertEqual(short["missing_seconds"], 3330)
        self.assertEqual(short["gaps"], 1)
        self.assertEqual(short["window_status"], "partial")

    def test_same_retained_data_has_different_hour_and_week_coverage(self):
        for end in range(-3540, 1, 60):
            self.add(end, [("tracker.org.example", "http_request", "passed", 1)])
        hour = self.view.intelligence(1)
        week = self.view.intelligence(168)
        self.assertEqual(hour["totals"], week["totals"])
        self.assertEqual(hour["coverage"]["recorded_seconds"], 3600)
        self.assertEqual(hour["coverage"]["window_status"], "full")
        self.assertEqual(week["coverage"]["recorded_seconds"], 3600)
        self.assertEqual(week["coverage"]["window_status"], "partial")
        self.assertEqual(week["coverage"]["missing_seconds"], 167 * 3600)

    def test_scheduling_delay_does_not_spend_query_work_allowance(self):
        wall, cpu = [0.0], [0.0]
        expired = insights._review_deadline(lambda: wall[0], lambda: cpu[0])
        wall[0], cpu[0] = .8, .13
        self.assertEqual(expired(), 0)
        wall[0], cpu[0] = 1.1, insights.QUERY_SECONDS
        self.assertEqual(expired(), 1)

    def test_review_keeps_a_hard_wall_deadline_even_when_the_thread_is_idle(self):
        wall = [0.0]
        expired = insights._review_deadline(lambda: wall[0], lambda: 0.0)
        wall[0] = insights.REVIEW_WALL_SECONDS
        self.assertEqual(expired(), 1)

    def test_expired_review_is_unavailable_without_publishing_a_partial_count(self):
        self.add(0, [(f"d{i}.org.example", "http_request", "passed", 1) for i in range(500)])
        with patch.object(insights, "_review_deadline", return_value=lambda: 1) as deadline:
            result = self.view.intelligence()
        deadline.assert_called_once_with()
        self.assertEqual(result["reason"], "recording_unavailable")
        self.assertIsNone(result["totals"]["allowed"])
        self.assertEqual(result["owners"], [])
