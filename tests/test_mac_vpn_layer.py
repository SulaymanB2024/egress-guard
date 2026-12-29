"""The Mullvad row and the chosen-off DNS filter, from synthetic answers only."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "macos/control-center/dashboard_overview.py"
spec = importlib.util.spec_from_file_location("vpn_overview", SOURCE)
overview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(overview)


class VpnTestCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        self.status = None
        self.answers = []
        self.process = True
        self.view = overview.Overview(
            self.state, lambda: lambda host, process: None, clock=lambda: 1_800_000_000.0,
            dns_status=self.state / "dns.json", telemetry=None, mullvad=lambda: self.status,
            resolve=lambda host: self.answers, running=lambda pattern, exact=False: self.process,
            desired_state=self.state / "desired.json")

    def want(self, dns):
        (self.state / "desired.json").write_text(json.dumps({"mullvad": {"dns": dns}}))


class VpnLayerTests(VpnTestCase):
    def test_every_mullvad_answer_maps_to_one_honest_state(self):
        cases = [
            ({"state": "connected", "details": {"location": {"city": "Chicago"}}}, "protected", "On", False),
            ({"state": "connecting"}, "reduced", "Connecting", True),
            ({"state": "error", "details": {"block_failure": True}}, "unprotected", "Not blocking", False),
            ({"state": "error", "details": {"cause": {"reason": "is_offline"}}}, "reduced", "Offline", True),
            ({"state": "error", "details": {"cause": "auth_failed"}}, "reduced", "Blocking", True),
            ({"state": "disconnected", "lockdown": True}, "reduced", "Blocking", True),
            ({"state": "disconnected", "lockdown": False}, "unprotected", "Off", False),
            ({"state": "disconnected", "lockdown": None}, "neutral", "Not checked", False),
            ({}, "neutral", "Not checked", False),
            ({"state": "connected", "details": "junk"}, "protected", "On", False),
        ]
        for status, state, word, blocking in cases:
            with self.subTest(status=status):
                self.status = status
                row = self.view._vpn_layer()
                self.assertEqual((row["state"], row["word"], bool(row.get("blocking"))), (state, word, blocking))

    def test_no_mullvad_means_no_row(self):
        self.assertIsNone(self.view._vpn_layer())

    def test_disconnected_status_asks_for_lockdown_mode(self):
        def run(command, **_):
            out = '{"state": "disconnected"}' if command[1] == "status" else "Block traffic when disconnected: on\n"
            return subprocess.CompletedProcess(command, 0, out)

        with patch.object(overview.os, "access", return_value=True), patch.object(overview.subprocess, "run", run):
            self.assertIs(overview.Overview._mullvad()["lockdown"], True)

    def test_a_silent_or_missing_cli_is_not_a_status(self):
        with patch.object(overview.os, "access", return_value=False):
            self.assertIsNone(overview.Overview._mullvad())
        with patch.object(overview.os, "access", return_value=True), \
                patch.object(overview.subprocess, "run", side_effect=subprocess.TimeoutExpired("mullvad", 4)):
            self.assertEqual(overview.Overview._mullvad(), {})


class NightlyStepStateTests(VpnTestCase):
    def test_every_nightly_status_has_a_state_and_none_of_them_is_a_false_failure(self):
        expected = {"ok": "ok", "running": "running", "failed": "failed", "skipped": "waiting", "pending": "pending",
                    "frozen": "skipped", "partial": "partial", "unavailable": "unavailable"}
        health = {"status": "ok", "last_run": 1.0, "stale": False, "steps": {
            f"learn.{name}": {"status": name, "error_type": None, "last_success_at": None} for name in expected}}
        module = types.SimpleNamespace(read_learning_health=lambda state, now: health)
        with patch.dict(sys.modules, {"evaluation_status": module}):
            steps = self.view._nightly(self.view.clock())["steps"]
        self.assertEqual({row["step"]: row["state"] for row in steps}, expected)

    def test_the_log_fallback_does_not_call_a_frozen_or_partial_step_failed(self):
        log = self.state / "learn" / "nightly.log"
        log.parent.mkdir()
        log.write_text("== nightly 2026-12-29T04:00:00-0600\n"
                       "-- learn.domain_nightly: frozen in 0.0s\n-- learn.id_nightly: partial in 2.0s\n"
                       "-- learn.retention: unavailable in 1.0s\n-- learn.history: failed (1) in 1.0s\n")
        module = types.SimpleNamespace(read_learning_health=lambda state, now: {"status": "unavailable"})
        with patch.dict(sys.modules, {"evaluation_status": module}):
            steps = self.view._nightly(self.view.clock())["steps"]
        self.assertEqual([row["state"] for row in steps], ["skipped", "partial", "unavailable", "failed"])


class ChosenDnsFilterTests(VpnTestCase):
    def dns(self):
        return self.view._dns_layer(self.view.clock(), self.view._vpn_layer())

    def setUp(self):
        super().setUp()
        self.status = {"state": "connected"}
        self.answers = ["192.0.2.10"]

    def test_filter_turned_off_on_purpose_is_not_a_failure(self):
        self.want([])
        self.assertEqual((self.dns()["state"], self.dns()["word"]), ("chosen", "Off by choice"))

    def test_filter_missing_without_that_choice_is_off(self):
        self.assertEqual(self.dns()["state"], "unprotected")
        self.want(["192.0.2.53"])
        self.assertEqual(self.dns()["state"], "unprotected")

    def test_a_blocking_vpn_means_the_filter_cannot_be_checked(self):
        self.status = {"state": "connecting"}
        self.answers = None
        self.assertEqual((self.dns()["state"], self.dns()["word"]), ("neutral", "Not checked"))

    def test_a_stopped_filter_is_still_reported_off(self):
        self.want([])
        self.process = False
        self.assertEqual(self.dns()["state"], "unprotected")


if __name__ == "__main__":
    unittest.main()
