"""Register real browser protection challenges without running Chrome in unit tests."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from egress_guard import evaluations as e


class NativeChallengeRegistrationTests(unittest.TestCase):
    def evaluate_browser(self, mutate=None, fail_command=None):
        calls = []
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            extension = Path(directory); (extension / "manifest.json").write_text("{}")
            def run(argv, source, *, timeout=120):
                calls.append((argv, timeout))
                result = {"exit_code": 0, "timeout": False, "spawn_error": False, "output": "", "duration_ms": 12}
                if len(argv) > 1 and Path(argv[1]).name == fail_command:
                    return {**result, "exit_code": 1, "output": "receiver assertion failed"}
                if "--out" not in argv:
                    return result
                script = Path(argv[1]).name
                count = {"ga4-encoding-native.mjs": 9, "gpc-native.mjs": 12}.get(script, 1)
                native = {"schema": 1, "nativeExecuted": True, "qualification": "PASS",
                          "checks": [{"name": "Native control " + str(index), "status": "PASS", "detail": "controlled result"} for index in range(count)]}
                if mutate:
                    mutate(script, native, result)
                if native.pop("omit_report", False) is not True:
                    Path(argv[argv.index("--out") + 1]).write_text(json.dumps(native))
                return result
            with patch.object(e, "run_command", side_effect=run), patch.object(e.shutil, "which", return_value="/test/node"):
                report = e.evaluate(root, ["browser"], chrome=sys.executable, extension=extension)
            for argv, timeout in calls:
                if len(argv) > 1 and Path(argv[1]).name in ("ga4-encoding-native.mjs", "gpc-native.mjs"):
                    self.assertEqual(timeout, 180)
                    self.assertEqual(argv[argv.index("--extension") + 1], str(extension.resolve()))
                    self.assertEqual(argv[argv.index("--chrome") + 1], str(Path(sys.executable).absolute()))
                    if Path(argv[1]).name == "ga4-encoding-native.mjs":
                        self.assertEqual(argv[argv.index("--baseline") + 1], str(extension.resolve()))
            return report, calls

    def test_receiver_regressions_run_in_browser_profile_and_failures_are_not_exposures(self):
        for script, identifier in (("chrome-hygiene.mjs", "browser-hygiene"),
                                   ("native-learning.mjs", "browser-local-learning")):
            with self.subTest(script=script), patch.object(e.sys, "platform", "darwin"):
                report, calls = self.evaluate_browser(fail_command=script)
                row = next(row for row in report["checks"] if row["id"] == identifier)
                self.assertEqual(row["status"], "FAIL")
                runs = [(argv, timeout) for argv, timeout in calls if len(argv) > 1 and Path(argv[1]).name == script]
                self.assertEqual(len(runs), 1)
                self.assertLessEqual(runs[0][1], 120)

    def test_both_challenges_are_bounded_and_registered_against_the_supplied_artifact(self):
        report, calls = self.evaluate_browser()
        states = {row["id"]: row["status"] for row in report["checks"]}
        self.assertEqual(states["browser-ga4"], "PASS")
        self.assertEqual(states["browser-gpc"], "PASS")
        self.assertIn("no new historical improvement", next(row["detail"] for row in report["checks"] if row["id"] == "browser-ga4"))
        self.assertEqual(len([argv for argv, _ in calls if "ga4-encoding-native.mjs" in " ".join(argv)]), 1)
        self.assertEqual(len([argv for argv, _ in calls if "gpc-native.mjs" in " ".join(argv)]), 1)

    def test_assertion_failure_in_either_challenge_remains_a_failure(self):
        for script, identifier in (("ga4-encoding-native.mjs", "browser-ga4"), ("gpc-native.mjs", "browser-gpc")):
            def mutate(current, native, result):
                if current == script:
                    native["checks"][0]["status"] = "FAIL"; native["qualification"] = "FAIL"; result["exit_code"] = 1
            report, _ = self.evaluate_browser(mutate)
            self.assertEqual(next(row["status"] for row in report["checks"] if row["id"] == identifier), "FAIL")
            self.assertEqual(report["status"], "FAIL")

    def test_missing_false_truncated_and_inconsistent_native_results_cannot_pass(self):
        mutations = [lambda native, result: native.update(nativeExecuted=False),
                     lambda native, result: native.update(nativeExecuted=1),
                     lambda native, result: native.update(schema=0),
                     lambda native, result: native.update(schema=True),
                     lambda native, result: native.update(checks=[]),
                     lambda native, result: native["checks"].pop(),
                     lambda native, result: native.update(qualification="NOT COVERED"),
                     lambda native, result: native["checks"][0].update(status="UNKNOWN"),
                     lambda native, result: native.update(omit_report=True),
                     lambda native, result: result.update(exit_code=7),
                     lambda native, result: result.update(timeout=True)]
        for transform in mutations:
            def mutate(script, native, result):
                if script == "ga4-encoding-native.mjs": transform(native, result)
            report, _ = self.evaluate_browser(mutate)
            self.assertEqual(next(row["status"] for row in report["checks"] if row["id"] == "browser-ga4"), "ERROR")
            self.assertEqual(next(row["status"] for row in report["checks"] if row["id"] == "browser-gpc"), "PASS")

    def test_missing_browser_prerequisites_do_not_dispatch_native_challenges(self):
        fake = {"exit_code": 0, "timeout": False, "spawn_error": False, "output": "", "duration_ms": 0}
        with patch.object(e, "run_command", return_value=fake) as run:
            report = e.evaluate(Path(__file__).resolve().parents[1], ["browser"], chrome="/missing/chrome")
        self.assertEqual(run.call_count, 2)  # source provenance only
        self.assertEqual(next(row["status"] for row in report["checks"] if row["profile"] == "browser"), "NOT_TESTED")


if __name__ == "__main__": unittest.main()
