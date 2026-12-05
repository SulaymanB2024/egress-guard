"""Synthetic retention, upgrade guard and irreversible path privacy controls."""
from contextlib import closing
from datetime import datetime, timedelta
import json
from pathlib import Path
import tempfile
import unittest

from learn import path_privacy, retention, store


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / "learn.sqlite3"
        self.db = store.connect(self.file)
        self.addCleanup(self.db.close)
        self.now = datetime(2026, 12, 5, 12).timestamp()

    def insert(self, day, ts, host):
        with self.db:
            store.add_observations(self.db, [{"day": day, "layer": "browser", "actor": "publisher.example",
                 "host": host, "count": 2, "features": {"paths": {":users:fixture-private-name": 2}}}])
            self.db.execute("INSERT INTO feedback VALUES(?,?,?,?,?,?)", (ts, "browser", None, host, "undo", None))
            self.db.execute("INSERT INTO predictions VALUES(?,?,?,?,?,?,?)", ("fixture", day, host, .2, "T0", None, ts))
            self.db.execute("INSERT INTO metrics VALUES(?,?,?)", (day, "idmodel.rows", 2))
            self.db.execute("INSERT INTO promotions VALUES(?,?,?,?,?,?,?)", (ts, host, "dns", "T3", "demote", None, "fixture"))

    def test_first_activation_with_old_evidence_holds_every_row(self):
        day = (datetime.fromtimestamp(self.now) - timedelta(days=31)).date().isoformat()
        self.insert(day, self.now - 31 * 86400, "fixture.example")
        result = retention.expire(self.db, self.now)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(sum(result["tables"][t]["expired"] for t in retention.EVIDENCE), 3)
        self.assertFalse(self.db.execute("SELECT 1 FROM retention_v1").fetchone())
        self.assertEqual(self.db.execute("SELECT count(*) FROM observations").fetchone()[0], 1)
        self.assertIn("fixture-private-name", self.db.execute("SELECT features FROM observations").fetchone()[0])

    def test_armed_expiry_keeps_aggregate_metrics_and_demotion_authority(self):
        self.insert("2026-12-05", self.now, "old.example")
        result = retention.expire(self.db, self.now)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["structural_rows"], 1)
        self.assertTrue(result["vacuumed"])
        self.assertNotIn(b"fixture-private-name", self.file.read_bytes())
        shape = json.loads(self.db.execute("SELECT features FROM observations").fetchone()[0])
        self.assertEqual([path_privacy.decode_key(k)[0] for k in shape["paths"]], ["/{word}/{other}"])
        now = self.now + 31 * 86400
        day = datetime.fromtimestamp(now).date().isoformat()
        self.insert(day, now, "new.example")
        result = retention.expire(self.db, now)
        self.assertEqual(result["deleted"], {"observations": 1, "predictions": 1, "feedback": 1})
        self.assertTrue(result["vacuumed"])
        for table in retention.EVIDENCE:
            self.assertEqual(self.db.execute(f"SELECT host FROM {table}").fetchall(), [("new.example",)])
        for table in ("metrics", "promotions"):
            self.assertEqual(self.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 2)
        self.assertFalse(retention.expire(self.db, now)["vacuumed"])

    def test_audit_does_not_create_activation_state(self):
        self.insert("2026-12-05", self.now, "fixture.example")
        with closing(store.connect_readonly(self.file)) as db:
            report = retention.audit(db, self.now)
            self.assertEqual(report["tables"]["predictions"]["expired"], 0)
            self.assertEqual(report["tables"]["observations"]["oldest"], "2026-12-05")
        self.assertNotIn("fixture.example", json.dumps(report))
        self.assertFalse(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='retention_v1'").fetchone())


class StructuralPathTests(unittest.TestCase):
    def test_no_segment_text_survives(self):
        cases = {
            "/": "/",
            "/collect/1234/abcdef012345": "/{word}/{num}/{hex}",
            "/users/7ca8e387-078c-40c0-9841-f8d001bf338b": "/{word}/{uuid}",
            "/reset/Alice/Private-words": "/{other}/{other}/{other}",
            "/alice@example.test/%2Fsecret/short": "/{other}/{other}/{other}",
            "/api/%31%32?private=value#fragment": "/{word}/{num}",
            "/{word}/{hex}": "/{word}/{hex}",
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(path_privacy.normalize_path(source), expected)
                self.assertEqual(path_privacy.normalize_path(expected), expected)


if __name__ == "__main__":
    unittest.main()
