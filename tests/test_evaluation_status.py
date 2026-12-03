import json
from pathlib import Path
import tempfile
import unittest

from egress_guard.evaluation_status import read_evaluations, read_learning_health


class EvaluationStatusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        (self.state / "evaluations").mkdir()
        self.path = self.state / "evaluations/latest.json"
        self.now = 1800000000

    def write(self, checks, **extra):
        if isinstance(checks, list):
            checks = [{"id": f"check:{index}", "profile": "core", **row} if isinstance(row, dict) else row
                      for index, row in enumerate(checks)]
        data = {"schema": 1, "profiles": ["core"], "generated_at": self.now - 60, "checks": checks, **extra}
        self.path.write_text(json.dumps(data))

    def test_absence_and_empty_checks_do_not_pass(self):
        self.assertEqual(read_evaluations(self.state)["status"], "NOT_TESTED")
        self.write([])
        self.assertEqual(read_evaluations(self.state, now=self.now)["state"], "unavailable")

    def test_outcome_recomputed_instead_of_trusting_summary(self):
        self.write([{"name": "Collector", "status": "LEAK"}, {"status": "NOT_TESTED"}],
                   status="PASS", summary={"pass": 2})
        report = read_evaluations(self.state, now=self.now)
        self.assertEqual(report["status"], "ATTENTION")
        self.assertEqual(report["summary"]["leaks"], 1)
        self.assertEqual(report["summary"]["skipped"], 4)

    def test_error_is_failure_and_all_pass_is_scoped(self):
        for state, expected in [("ERROR", "FAIL"), ("FAIL", "FAIL"), ("NOT_TESTED", "INCOMPLETE"), ("PASS", "INCOMPLETE")]:
            self.write([{"name": "Fixture", "status": state, "profile": "core"}])
            self.assertEqual(read_evaluations(self.state, now=self.now)["status"], expected)
        profiles = ["quick", "core", "browser", "fingerprint"]
        self.write([{"id": name, "profile": name, "status": "PASS"} for name in profiles], profiles=profiles)
        self.assertEqual(read_evaluations(self.state, now=self.now)["status"], "PASS")

    def test_stale_and_future_are_not_current_results(self):
        self.write([{"status": "PASS"}], generated_at=self.now - 37 * 3600)
        self.assertEqual(read_evaluations(self.state, now=self.now)["state"], "stale")
        self.write([{"status": "PASS"}], generated_at=self.now + 1000)
        self.assertEqual(read_evaluations(self.state, now=self.now)["state"], "unavailable")

    def test_unknown_or_malformed_status_is_unavailable(self):
        for checks in [[{"status": "PASS"}, {"status": "success"}], [{"status": []}], [None], "PASS"]:
            self.write(checks)
            self.assertEqual(read_evaluations(self.state, now=self.now)["state"], "unavailable")

    def test_report_size_and_symlinks_are_bounded(self):
        self.path.write_text(" " * (1024 * 1024 + 1))
        self.assertEqual(read_evaluations(self.state)["state"], "unavailable")
        self.path.unlink()
        self.path.symlink_to(self.state / "not-a-report")
        self.assertEqual(read_evaluations(self.state)["state"], "unavailable")

    def test_learning_requires_valid_structured_state(self):
        folder = self.state / "learn"
        folder.mkdir()
        self.assertEqual(read_learning_health(self.state)["status"], "unavailable")
        data = {"schema_version": 1, "status": "degraded", "started_at": self.now - 90,
                "completed_at": self.now - 60,
                "steps": {"learn.domain_nightly": {"status": "failed", "error_type": "OperationalError"}}}
        (folder / "health.json").write_text(json.dumps(data))
        report = read_learning_health(self.state, now=self.now)
        self.assertEqual(report["status"], "degraded")
        self.assertFalse(report["stale"])
        self.assertEqual(report["steps"]["learn.domain_nightly"]["error_type"], "OperationalError")
