"""Measurement integrity: failures, timeouts and absent controls never pass."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from egress_guard import evaluations as e


class EvaluationTests(unittest.TestCase):
    def test_missing_and_incomplete_are_not_success(self):
        self.assertEqual(e.summarize([])[0], "INCOMPLETE")
        for state, expected in (("PASS", "PASS"), ("LEAK", "ATTENTION"), ("NOT_TESTED", "INCOMPLETE"),
                                ("ERROR", "FAIL"), ("FAIL", "FAIL")):
            row = e.check("id", "quick", "control", state, "detail")
            self.assertEqual(e.summarize([row])[0], expected)
        rows = [e.check("x", "core", "surviving token", "LEAK", "residual"), e.check("y", "quick", "not run", "NOT_TESTED", "missing")]
        self.assertEqual(e.summarize(rows), ("ATTENTION", {"pass": 0, "fail": 0, "leak": 1, "error": 0, "not_tested": 1}))

    def test_private_atomic_publication_preserves_previous_and_changed_states(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "evaluations"
            first = {"schema": 1, "checks": [e.check("x", "quick", "control", "PASS", "ok")]}
            e.publish(first, target)
            second = {"schema": 1, "checks": [e.check("x", "quick", "control", "FAIL", "broken")]}
            latest = e.publish(second, target)
            self.assertEqual(e.read_json(latest)["changes"], [{"id": "x", "before": "PASS", "after": "FAIL"}])
            self.assertEqual(e.read_json(target / "previous.json"), first)
            self.assertEqual(stat.S_IMODE(latest.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assertEqual([p.name for p in target.iterdir() if p.name.startswith(".evaluation-")], [])

    def test_symlink_destination_directory_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            real = Path(directory) / "real"; real.mkdir()
            link = Path(directory) / "link"; link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(ValueError):
                e.publish({"schema": 1, "checks": []}, link)
            self.assertEqual(list(real.iterdir()), [])

    def test_oversized_report_and_invalid_status_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "large.json"; file.write_bytes(b" " * (e.MAX_REPORT + 1))
            with self.assertRaises(ValueError):
                e.read_json(file)
        with self.assertRaises(ValueError):
            e.check("a", "quick", "name", "UNKNOWN", "detail")

    def test_subprocess_timeout_and_nonzero_remain_failures(self):
        root = Path(__file__).resolve().parents[1]
        timeout = e.run_command([sys.executable, "-c", "import time; time.sleep(10)"], root, timeout=0.05)
        self.assertTrue(timeout["timeout"])
        self.assertEqual(e.outcome(timeout)[0], "ERROR")
        failed = e.run_command([sys.executable, "-c", "raise SystemExit(7)"], root, timeout=5)
        self.assertEqual(failed["exit_code"], 7)
        self.assertEqual(e.outcome(failed)[0], "FAIL")
        unavailable = e.run_command(["/nonexistent/egress-eval-command"], root)
        self.assertEqual(e.outcome(unavailable)[0], "ERROR")

    def test_large_process_output_is_bounded_and_drained(self):
        result = e.run_command([sys.executable, "-c", "import sys; sys.stdout.write('x'*1000000+'done')"], Path.cwd())
        self.assertEqual(result["exit_code"], 0)
        self.assertLessEqual(len(result["output"]), 65536)
        self.assertTrue(result["output"].endswith("done"))

    def test_unavailable_native_prerequisites_are_explicit(self):
        root = Path(__file__).resolve().parents[1]
        report = e.evaluate(root, ["fingerprint"], chrome="/missing/chrome")
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["checks"][0]["status"], "NOT_TESTED")
        self.assertIn("core", report["untested_profiles"])

    def test_successful_process_without_native_report_is_error(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            extension = Path(directory); (extension / "manifest.json").write_text("{}")
            fake = {"exit_code": 0, "spawn_error": False, "timeout": False, "output": "", "duration_ms": 0}
            with patch.object(e, "run_command", return_value=fake):
                result = e.evaluate(root, ["fingerprint"], chrome=sys.executable, extension=extension)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["checks"][0]["status"], "ERROR")


if __name__ == "__main__":
    unittest.main()
