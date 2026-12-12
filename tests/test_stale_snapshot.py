"""A refresh must keep retained observation dates and release read snapshots."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from egress_guard.evaluation_outcome import PROFILES
from egress_guard.evaluation_status import read_evaluations
from egress_guard.evaluation_store import publish
from egress_guard.insights import read_insights


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.directory = self.state / "evaluations"
        self.directory.mkdir()
        now = datetime.now(timezone.utc)
        self.fresh = now.isoformat()
        self.old = (now - timedelta(hours=37)).isoformat()

    def refresh(self):
        report = {"profiles": ["quick"], "checks": [{"id": "quick", "profile": "quick", "status": "PASS"}]}
        publish(report, self.directory)
        return report

    def seed(self, checked, generated):
        report = {"schema": 1, "profiles": list(PROFILES), "source": {}, "generated_at": generated,
                  "checks": [{"id": name, "profile": name, "status": "PASS",
                              "generated_at": checked if name == "core" else self.fresh} for name in PROFILES]}
        (self.directory / "latest.json").write_text(json.dumps(report))

    def test_old_check_survives_migration_and_subsequent_profile_reload(self):
        self.seed(self.old, self.fresh)
        for _ in range(2):
            report = self.refresh()
            self.assertEqual(report["status"], "INCOMPLETE")
            self.assertEqual(report["profile_runs"]["core"]["status"], "INCOMPLETE")
            self.assertEqual(report["generated_at"], self.old)
            self.assertEqual(report["summary"]["pass"], len(PROFILES))
            self.assertEqual(read_evaluations(self.state)["state"], "stale")

    def test_old_header_does_not_replace_a_newer_check(self):
        self.seed(self.fresh, self.old)
        report = self.refresh()
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["profile_runs"]["core"]["status"], "INCOMPLETE")
        core = next(row for row in report["checks"] if row["profile"] == "core")
        self.assertEqual(core["generated_at"], self.fresh)

    def test_bad_explicit_date_cannot_inherit_a_fresh_header(self):
        self.seed(None, self.fresh)
        report = self.refresh()
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertIn("core", report["untested_profiles"])

    def test_missing_time_in_explicit_legacy_run_cannot_inherit_header(self):
        self.seed(self.fresh, self.fresh)
        path = self.directory / "latest.json"
        report = json.loads(path.read_text())
        report["profile_runs"] = {"core": {"status": "PASS"}}
        path.write_text(json.dumps(report))
        self.assertIn("core", self.refresh()["untested_profiles"])

    def test_missing_date_on_retained_profile_does_not_abort_publication(self):
        (self.directory / "latest-core.json").write_text(json.dumps({"schema": 1, "profiles": ["core"]}))
        self.assertIn("core", self.refresh()["untested_profiles"])

    def test_insights_releases_connection_on_success_and_error(self):
        path = self.state / "ledger.sqlite3"
        for malformed in (False, True):
            with self.subTest(malformed=malformed):
                db = sqlite3.connect(path)
                self.addCleanup(db.close)
                if malformed:
                    db.execute("CREATE TABLE events (wrong_column INTEGER)")
                with patch("sqlite3.connect", return_value=db):
                    if malformed:
                        with self.assertRaises(sqlite3.OperationalError):
                            read_insights(path)
                    else:
                        read_insights(path)
                with self.assertRaises(sqlite3.ProgrammingError):
                    db.execute("SELECT 1")
