"""Profile retention, provenance and the same producer/reader fingerprint boundary."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

from egress_guard import evaluations as e
from egress_guard.evaluation_outcome import complete_checks, summarize
from egress_guard.fingerprint_report import summarize_fingerprint, read_fingerprint_summary


def observation(profile, *, age=0, revision="a" * 40, state="PASS"):
    at = (datetime.now(timezone.utc) - timedelta(hours=age)).isoformat()
    return {"schema": 1, "generated_at": at, "run_id": profile + str(age), "profiles": [profile],
            "source": {"revision": revision, "dirty": False}, "checks": [e.check(profile + "-control", profile, "Control", state, "Observed control")], "exposures": []}


def fingerprint_native():
    descriptor = {"id": "canvas2d-render", "version": 1, "family": "rendering", "scope": "device", "contexts": ["top"], "timeout_ms": 700,
                  "permission": "none", "source": "https://html.spec.whatwg.org/multipage/canvas.html"}
    probe = {**descriptor, "status": "MEASURED", "contexts_measured": ["top"], "samples": 8, "lattice_complete": True,
             "status_counts": {"MEASURED": 8}, "persistence": "STABLE", "cross_profile": "NOT_TESTED", "realm_consistency": "AGREES_WHERE_MEASURED",
             "lie_behavior": "NOT_TESTED", "unchanged_from_baseline_contexts": ["top"],
             "contexts": [{"context": "top", "status": "MEASURED", "persistence": "STABLE", "cross_profile": "NOT_TESTED"}],
             "timing_ms": {"p50": .1, "p95": 2}, "detail": "Observed repeatability on this machine."}
    return {"engine": "egress-fingerprint-lab/2", "generated_at": datetime.now(timezone.utc).isoformat(),
            "configuration": {"profiles_per_arm": 1, "sites": 2, "rounds": 2, "contexts": ["top"], "viewport": [1440, 900],
                              "fixture_secure_context_override": True, "nonproxied_webrtc_udp": False, "public_uploads": False},
            "artifact": {"sha256": "a" * 64, "file_count": 20, "total_bytes": 1024, "manifest_version": "1.1.0"}, "catalog": [descriptor],
            "observations": [{"value": "private raw pixels", "digest": "private run digest"}],
            "lab": {"schema": 1, "probe_count": 1, "observation_count": 8, "context_counts": {"top": 8}, "context_status_counts": {"COMPLETE": 8},
                    "status_counts": {"MEASURED": 8}, "timing": {"total_ms": 100, "p50_probe_ms": .1, "p95_probe_ms": 2, "scope": "Wall time only."},
                    "summary": {"stable_cross_site": 1, "stable_across_profiles": 0, "variable": 0, "incomplete": 0, "inconsistent": 0, "invariant_mismatches": 0, "unsupported": 0}, "probes": [probe]}}


class ProfilePersistenceTests(unittest.TestCase):
    def test_quick_retains_browser_fingerprint_dates_sources_and_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            browser = observation("browser", age=40)
            browser["browser_artifact"] = {"build": "old-artifact"}
            e.publish(browser, directory)
            fingerprint = observation("fingerprint", age=20)
            fingerprint["fingerprint_lab"] = {"artifact": {"sha256": "b" * 64}, "generated_at": fingerprint["generated_at"]}
            e.publish(fingerprint, directory)
            quick = observation("quick", revision="c" * 40)
            e.publish(quick, directory)
            self.assertEqual(set(quick["profiles"]), {"quick", "browser", "fingerprint"})
            self.assertEqual(quick["generated_at"], browser["generated_at"])
            self.assertEqual(quick["profile_runs"]["fingerprint"]["generated_at"], fingerprint["profile_runs"]["fingerprint"]["generated_at"])
            self.assertEqual(quick["profile_runs"]["browser"]["artifact"]["build"], "old-artifact")
            self.assertEqual(quick["profile_runs"]["browser"]["source"]["revision"], "a" * 40)
            self.assertTrue(quick["mixed_sources"])
            self.assertEqual(quick["status"], "INCOMPLETE")
            self.assertEqual(quick["last_run"]["profiles"], ["quick"])
            self.assertTrue((Path(directory) / "latest-fingerprint.json").exists())
            self.assertEqual(stat.S_IMODE((Path(directory) / "latest-fingerprint.json").stat().st_mode), 0o600)
            self.assertEqual(next(row["generated_at"] for row in quick["checks"] if row["profile"] == "browser"), browser["generated_at"])

    def test_failed_attempt_replaces_its_own_profile_without_erasing_other_results(self):
        with tempfile.TemporaryDirectory() as directory:
            e.publish(observation("browser", age=2), directory)
            e.publish(observation("quick", age=1), directory)
            failed = observation("quick", state="ERROR")
            e.publish(failed, directory)
            self.assertEqual(failed["status"], "FAIL")
            self.assertEqual(next(row["status"] for row in failed["checks"] if row["profile"] == "browser"), "PASS")
            self.assertEqual(next(row["status"] for row in failed["checks"] if row["profile"] == "quick"), "ERROR")
            self.assertIn({"id": "quick-control", "before": "PASS", "after": "ERROR"}, failed["changes"])

    def test_legacy_complete_report_migrates_before_quick_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            old = observation("browser", age=4)
            (Path(directory) / "latest.json").write_text(json.dumps(old))
            new = observation("quick")
            e.publish(new, directory)
            self.assertIn("browser", new["profiles"])
            self.assertEqual(new["profile_runs"]["browser"]["generated_at"], old["generated_at"])

    def test_same_missing_profile_rules_drive_producer_and_reader(self):
        checks = [e.check("quick", "quick", "Control", "PASS", "ok")]
        self.assertEqual(summarize(checks, required_profiles=e.PROFILES), summarize(complete_checks(checks)))
        self.assertEqual(summarize(checks, required_profiles=e.PROFILES)[0], "INCOMPLETE")

    def test_private_reader_rejects_symlinks_and_fifos_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            actual = Path(directory) / "actual.json"; actual.write_text("{}")
            link = Path(directory) / "link.json"; link.symlink_to(actual)
            with self.assertRaises(OSError): e.read_json(link)
            fifo = Path(directory) / "pipe"; os.mkfifo(fifo)
            with self.assertRaises(ValueError): e.read_json(fifo)


class FingerprintBoundaryTests(unittest.TestCase):
    def test_summary_roundtrip_discards_raw_values_digests_and_unknown_fields(self):
        native = fingerprint_native()
        native["lab"]["raw"] = "private GPU model"
        native["lab"]["probes"][0]["digest"] = "private run digest"
        summary = summarize_fingerprint(native)
        self.assertEqual(read_fingerprint_summary(summary), summary)
        serialized = json.dumps(summary)
        for value in ("private raw pixels", "private run digest", "private GPU model", '"observations"'):
            self.assertNotIn(value, serialized)
        self.assertLess(len(serialized), 64000)

    def test_invalid_counters_privacy_flags_contexts_and_fake_summary_are_rejected(self):
        for mutate in (lambda value: value["lab"]["status_counts"].update(MEASURED=10001),
                       lambda value: value["lab"]["status_counts"].update(MEASURED=float("nan")),
                       lambda value: value["lab"]["summary"].update(stable_cross_site=0),
                       lambda value: value["lab"]["probes"][0].update(status="PARTIAL"),
                       lambda value: value["configuration"].update(public_uploads=True),
                       lambda value: value["configuration"].update(render_scheduler="unqualified"),
                       lambda value: value["configuration"].update(contexts=[["top"]]),
                       lambda value: value["lab"]["probes"][0].update(contexts=[{"context": "top", "status": "MEASURED", "persistence": "STABLE", "cross_profile": "STABLE"}] * 2),
                       lambda value: value["lab"].update(timing=[])):
            native = fingerprint_native(); mutate(native)
            with self.assertRaises(ValueError): summarize_fingerprint(native)
        summary = summarize_fingerprint(fingerprint_native()); summary["configuration"]["contexts"] = [["top"]]
        self.assertIsNone(read_fingerprint_summary(summary))
        self.assertIsNone(read_fingerprint_summary(None))


if __name__ == "__main__": unittest.main()
