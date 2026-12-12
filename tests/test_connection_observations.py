import sqlite3
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from egress_guard.connection_observations import ConnectionObservations


class ConnectionObservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.now = 1800000000
        self.reader = ConnectionObservations(self.state, clock=lambda: self.now)

    def seed(self):
        db = sqlite3.connect(self.state / "ledger.sqlite3")
        db.executescript("""
            CREATE TABLE destinations(process TEXT,host TEXT,first_ts REAL,last_ts REAL,count INTEGER);
            CREATE TABLE domain_windows(id INTEGER,started_at REAL,ended_at REAL,overflow INTEGER);
            CREATE TABLE domain_counts(window_id INTEGER,host TEXT,event TEXT,decision TEXT,count INTEGER);
        """)
        self.addCleanup(db.close)
        return db

    def test_missing_is_unknown_without_creating_database(self):
        value = self.reader.read("not-seen.example")
        self.assertFalse(value["available"])
        self.assertIsNone(value["passed"])
        self.assertFalse((self.state / "ledger.sqlite3").exists())

    def test_older_selected_host_survives_recent_sample_limit(self):
        db = self.seed()
        db.execute("INSERT INTO domain_windows VALUES(1,?,?,0)", (self.now - 3600, self.now - 3540))
        db.execute("INSERT INTO domain_counts VALUES(1,'older.example','tls_handshake','passed',7)")
        db.execute("INSERT INTO domain_counts VALUES(1,'older.example','tls_handshake','blocked',2)")
        # Hundreds of newer hosts would push this host out of the old UI sample.
        db.executemany("INSERT INTO destinations VALUES('system proxy',?,?,?,99)",
                       [(f"new{i}.example", self.now - 30, self.now - 10) for i in range(500)])
        db.commit()
        value = self.reader.read("older.example")
        self.assertEqual((value["passed"], value["blocked"]), (7, 2))
        self.assertTrue(value["partial"])
        self.assertEqual(value["first_seen"], self.now - 3600)

    def test_lifetime_counter_is_not_relabelled_as_allowed_today(self):
        db = self.seed()
        db.execute("INSERT INTO destinations VALUES('/private/apps/Notes','api.example',?,?,90000)",
                   (self.now - 7 * 86400, self.now - 30))
        db.commit()
        value = self.reader.read("api.example")
        self.assertTrue(value["available"])
        self.assertEqual(value["state"], "observed")
        self.assertIsNone(value["passed"])
        self.assertIsNone(value["blocked"])
        self.assertIsNone(value["observed"])
        self.assertEqual(value["processes"], [{"name": "Notes", "passed": None, "blocked": None}])

    def test_window_overflow_and_gaps_remain_partial(self):
        db = self.seed()
        db.execute("INSERT INTO domain_windows VALUES(1,?,?,1)", (self.now - 86400, self.now - 10000))
        db.execute("INSERT INTO domain_windows VALUES(2,?,?,0)", (self.now - 9900, self.now - 1))
        db.execute("INSERT INTO domain_counts VALUES(1,'host.example','tls_handshake','blocked',1)")
        db.commit()
        value = self.reader.read("host.example")
        self.assertTrue(value["partial"])
        self.assertEqual(value["blocked"], 1)

    def test_readonly_parameterized_query_and_bounded_cache(self):
        db = self.seed()
        db.execute("INSERT INTO domain_windows VALUES(1,?,?,0)", (self.now - 86400, self.now - 1))
        db.commit()
        self.reader.read("' OR 1=1; DROP TABLE destinations; --")
        self.assertTrue(db.execute("SELECT 1 FROM destinations").fetchall() == [])
        for i in range(150):
            self.reader.read(f"host{i}.example")
        self.assertEqual(len(self.reader.cache), 128)

    def test_negative_recorded_count_cannot_look_like_success(self):
        db = self.seed()
        db.execute("INSERT INTO domain_windows VALUES(1,?,?,0)", (self.now - 86400, self.now - 1))
        db.execute("INSERT INTO domain_counts VALUES(1,'host.example','tls_handshake','passed',-5)")
        db.commit()
        value = self.reader.read("host.example")
        self.assertFalse(value["available"])
        self.assertIsNone(value["passed"])

    def test_valid_counts_cannot_mask_invalid_rows_in_the_total(self):
        db = self.seed()
        db.execute("INSERT INTO domain_windows VALUES(1,?,?,0)", (self.now - 86400, self.now))
        for index, invalid in enumerate((-5, None, "missing", 1.5)):
            with self.subTest(invalid=invalid):
                host = f"row{index}.example"
                db.execute("INSERT INTO domain_counts VALUES(1,?,'tls_handshake','passed',9)", (host,))
                db.execute("INSERT INTO domain_counts VALUES(1,?,'http_request','passed',?)", (host, invalid))
                db.commit()
                value = self.reader.read(host)
                self.assertEqual(value["state"], "unavailable")
                self.assertIsNone(value["passed"])
                self.assertIsNone(value["blocked"])

    def test_future_contacts_cannot_crowd_out_current_observation(self):
        db = self.seed()
        db.executemany("INSERT INTO destinations VALUES(?,'api.example',?,?,1)",
                       [(f"future{i}", self.now + 1, self.now + 1) for i in range(16)]
                       + [("Notes", self.now - 5, self.now)])
        db.commit()
        value = self.reader.read("api.example")
        self.assertEqual(value["last_seen"], self.now)
        self.assertEqual([row["name"] for row in value["processes"]], ["Notes"])

    def test_pruning_between_coverage_and_count_queries_keeps_one_snapshot(self):
        db = self.seed()
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("INSERT INTO domain_windows VALUES(1,?,?,0)", (self.now - 86400, self.now))
        db.execute("INSERT INTO domain_counts VALUES(1,'host.example','tls_handshake','blocked',7)")
        db.commit()

        def prune_on_count_query(sql):
            if "SUM(c.count)" in sql:
                with db:
                    db.execute("DELETE FROM domain_counts")
                    db.execute("DELETE FROM domain_windows")

        reader = sqlite3.connect(self.state / "ledger.sqlite3")
        reader.set_trace_callback(prune_on_count_query)
        with patch("sqlite3.connect", return_value=reader):
            value = self.reader.read("host.example")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM domain_windows").fetchone(), (0,))
        self.assertEqual(value["blocked"], 7)
        self.assertFalse(value["partial"])

    def test_invalid_end_cannot_turn_a_recent_block_into_a_complete_zero(self):
        db = self.seed()
        db.execute("INSERT INTO domain_windows VALUES(1,?,?,0)", (self.now - 86400, self.now - 60))
        db.execute("INSERT INTO domain_windows VALUES(2,?,?,0)", (self.now - 60, self.now + 1))
        db.execute("INSERT INTO domain_counts VALUES(2,'host.example','tls_handshake','blocked',7)")
        db.commit()
        # A valid window still in progress is outside the completed totals.
        self.assertEqual(self.reader.read("host.example")["blocked"], 0)
        for end in ("broken", None, float("inf")):
            with self.subTest(end=end):
                db.execute("UPDATE domain_windows SET ended_at=? WHERE id=2", (end,))
                db.commit()
                value = ConnectionObservations(self.state, clock=lambda: self.now).read("host.example")
                self.assertEqual(value["state"], "unavailable")
                self.assertTrue(value["partial"])
                self.assertIsNone(value["blocked"])

    def test_malformed_or_reversed_window_is_unavailable(self):
        db = self.seed()
        db.execute("INSERT INTO domain_counts VALUES(1,'host.example','tls_handshake','passed',7)")
        for start in ("broken", self.now, self.now + 1):
            with self.subTest(start=start):
                db.execute("DELETE FROM domain_windows")
                db.execute("INSERT INTO domain_windows VALUES(1,?,?,0)", (start, self.now))
                db.commit()
                value = ConnectionObservations(self.state, clock=lambda: self.now).read("host.example")
                self.assertEqual(value["state"], "unavailable")
                self.assertIsNone(value["passed"])
