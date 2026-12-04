import sqlite3
from pathlib import Path
import tempfile
import unittest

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
