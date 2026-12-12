from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from egress_guard.evaluation_status import read_evaluations, read_learning_health
from egress_guard.evaluation_outcome import PROFILES
from egress_guard.evaluation_store import publish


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
        self.assertEqual(report["summary"]["skipped"], len(PROFILES))  # one NOT_TESTED row plus every profile but core

    def test_error_is_failure_and_all_pass_is_scoped(self):
        for state, expected in [("ERROR", "FAIL"), ("FAIL", "FAIL"), ("NOT_TESTED", "INCOMPLETE"), ("PASS", "INCOMPLETE")]:
            self.write([{"name": "Fixture", "status": state, "profile": "core"}])
            self.assertEqual(read_evaluations(self.state, now=self.now)["status"], expected)
        profiles = list(PROFILES)
        self.write([{"id": name, "profile": name, "status": "PASS"} for name in profiles], profiles=profiles)
        self.assertEqual(read_evaluations(self.state, now=self.now)["status"], "PASS")

    def test_stale_and_future_are_not_current_results(self):
        self.write([{"status": "PASS"}], generated_at=self.now - 37 * 3600)
        self.assertEqual(read_evaluations(self.state, now=self.now)["state"], "stale")
        self.write([{"status": "PASS"}], generated_at=self.now + 1000)
        self.assertEqual(read_evaluations(self.state, now=self.now)["state"], "unavailable")

    def test_quick_refresh_cannot_rescue_stale_passes(self):
        now = datetime.now(timezone.utc)
        old = {"profiles": list(PROFILES), "generated_at": (now - timedelta(hours=37)).isoformat(),
               "checks": [{"id": name, "profile": name, "status": "PASS"} for name in PROFILES]}
        publish(old, self.path.parent)
        quick = {"profiles": ["quick"], "generated_at": now.isoformat(),
                 "checks": [{"id": "quick", "profile": "quick", "status": "PASS"}]}
        publish(quick, self.path.parent)
        self.assertEqual(quick["status"], "INCOMPLETE")
        self.assertEqual(quick["profile_runs"]["quick"]["status"], "PASS")
        self.assertEqual(quick["profile_runs"]["browser"]["status"], "INCOMPLETE")
        report = read_evaluations(self.state, now=now.timestamp())
        self.assertTrue(report["stale"])
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["summary"]["passed"], len(PROFILES))

    def test_stale_coverage_preserves_failure_and_exposure_priority(self):
        for state, expected in [("PASS", "INCOMPLETE"), ("FAIL", "FAIL"), ("ERROR", "FAIL"), ("LEAK", "ATTENTION")]:
            checks = [{"profile": name, "status": state if name == "core" else "PASS"} for name in PROFILES]
            self.write(checks, profiles=list(PROFILES), generated_at=self.now - 37 * 3600)
            self.assertEqual(read_evaluations(self.state, now=self.now)["status"], expected)

    def test_fresh_header_cannot_refresh_old_check_or_profile(self):
        for source in ("check", "profile"):
            old = self.now - 37 * 3600
            checks = [{"profile": name, "status": "PASS"} for name in PROFILES]
            runs = {name: {"generated_at": self.now, "status": "PASS"} for name in PROFILES}
            if source == "check":
                checks[0]["generated_at"] = old
            else:
                runs["quick"]["generated_at"] = old
                checks[0]["generated_at"] = self.now
            self.write(checks, profiles=list(PROFILES), profile_runs=runs)
            report = read_evaluations(self.state, now=self.now)
            self.assertEqual(report["state"], "stale")
            self.assertEqual(report["status"], "INCOMPLETE")
            self.assertEqual(report["generated_at"], old)
            self.assertEqual(report["profile_runs"]["quick"]["status"], "INCOMPLETE")

    def test_invalid_explicit_check_time_never_falls_back_to_fresh_header(self):
        for stamp in ("invalid", self.now + 301, 10 ** 400, None):
            checks = [{"profile": name, "status": "PASS", "generated_at": stamp} for name in PROFILES]
            self.write(checks, profiles=list(PROFILES))
            self.assertEqual(read_evaluations(self.state, now=self.now)["state"], "unavailable")

    def test_exact_age_limit_is_current_and_newer_checks_keep_their_dates(self):
        checks = [{"profile": name, "status": "PASS", "generated_at": self.now} for name in PROFILES]
        self.write(checks, profiles=list(PROFILES), generated_at=self.now - 36 * 3600)
        self.assertEqual(read_evaluations(self.state, now=self.now)["status"], "PASS")
        report = read_evaluations(self.state, now=self.now + 1)
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["suites"][0]["checked_at"], self.now)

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

    def test_pending_steps_keep_mid_run_health_visible(self):
        folder = self.state / "learn"
        folder.mkdir()
        data = {"schema_version": 1, "status": "running", "started_at": self.now - 90,
                "steps": {"learn.current": {"status": "running"}, "learn.next": {"status": "pending"}}}
        (folder / "health.json").write_text(json.dumps(data))
        report = read_learning_health(self.state, now=self.now)
        self.assertEqual(report["status"], "running")
        self.assertEqual(report["steps"]["learn.next"]["status"], "pending")

    def test_evidence_health_states_preserve_other_steps(self):
        folder = self.state / "learn"
        folder.mkdir()
        data = {"schema_version": 1, "status": "degraded", "started_at": self.now - 90, "completed_at": self.now - 30,
                "steps": {"learn.retention": {"status": "ok"}, "learn.domain_nightly": {"status": "frozen"},
                          "learn.id_nightly": {"status": "partial"}, "learn.next": {"status": "unavailable"}}}
        (folder / "health.json").write_text(json.dumps(data))
        report = read_learning_health(self.state, now=self.now)
        self.assertEqual(report["status"], "degraded")
        self.assertEqual({key: value["status"] for key, value in report["steps"].items()},
                         {key: value["status"] for key, value in data["steps"].items()})

    def lab(self):
        descriptor = {"id": "canvas", "version": 1, "family": "rendering", "scope": "device",
                      "contexts": ["top"], "timeout_ms": 300, "permission": "none",
                      "source": "https://html.spec.whatwg.org/multipage/canvas.html"}
        return {"schema": 1, "engine": "egress-fingerprint-lab/2", "generated_at": "2027-01-15T07:59:00Z",
                "artifact": {"sha256": "a" * 64, "file_count": 10, "total_bytes": 200, "manifest_version": "0.12"},
                "probe_count": 1, "observation_count": 48, "context_counts": {"top": 8},
                "context_status_counts": {"COMPLETE": 8}, "status_counts": {"MEASURED": 48},
                "summary": {key: int(key in ("stable_cross_site", "stable_across_profiles")) for key in
                            ("stable_cross_site", "stable_across_profiles", "variable", "incomplete", "inconsistent", "invariant_mismatches", "unsupported")},
                "timing": {"total_ms": 14000, "p50_probe_ms": 1, "p95_probe_ms": 2, "scope": "Elapsed time"},
                "configuration": {"profiles_per_arm": 2, "sites": 2, "rounds": 2, "contexts": ["top"], "viewport": [1440, 900],
                                  "public_uploads": False, "nonproxied_webrtc_udp": False,
                                  "fixture_secure_context_override": True, "raw_identity": "private"},
                "catalog": [descriptor], "observations": [{"digest": "private"}],
                "probes": [{**descriptor, "status": "MEASURED", "contexts_measured": ["top"],
                            "persistence": "STABLE", "cross_profile": "STABLE", "samples": 48,
                            "status_counts": {"MEASURED": 48}, "lattice_complete": True,
                            "realm_consistency": "AGREES_WHERE_MEASURED", "lie_behavior": "NOT_TESTED",
                            "unchanged_from_baseline_contexts": ["top"], "detail": "Measured synthetic fixture.",
                            "contexts": [{"context": "top", "status": "MEASURED", "persistence": "STABLE", "cross_profile": "STABLE"}],
                            "raw": "private", "digest": "private"}]}

    def test_lab_exposes_only_bounded_presentation_metadata(self):
        self.write([{"status": "PASS"}], fingerprint_lab=self.lab())
        report = read_evaluations(self.state, now=self.now)
        lab = report["fingerprint_lab"]
        self.assertEqual(lab["probe_count"], 1)
        self.assertEqual(lab["probes"][0]["persistence"], "STABLE")
        self.assertNotIn("private", json.dumps(lab))
        self.assertNotIn("observations", lab)

    def test_malformed_lab_does_not_discard_valid_checks_or_raise(self):
        for key, value in [("probes", [None]), ("probe_count", -1), ("probes", []), ("status_counts", [1])]:
            lab = self.lab()
            lab[key] = value
            self.write([{"status": "LEAK"}], fingerprint_lab=lab)
            report = read_evaluations(self.state, now=self.now)
            self.assertEqual(report["status"], "ATTENTION")
        lab = self.lab()
        lab["probes"][0]["contexts_measured"] = [{}]
        self.write([{"status": "PASS"}], fingerprint_lab=lab)
        self.assertNotIn("fingerprint_lab", read_evaluations(self.state, now=self.now))
