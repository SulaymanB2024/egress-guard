"""The control center's input-shaper switch: off by default, a LaunchAgent only while on, no input in any file."""
import importlib.util
import json
from pathlib import Path
import plistlib
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ADAPTER = Path(__file__).resolve().parents[1] / "macos/control-center"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


shaper = load_module("input_shaper", ADAPTER / "input_shaper.py")


class Launchctl:
    def __init__(self, fail_bootstrap=False):
        self.calls, self.fail_bootstrap = [], fail_bootstrap

    def __call__(self, args, **_):
        self.calls.append(args)
        code = 5 if (self.fail_bootstrap and args[1] == "bootstrap") else 0
        return types.SimpleNamespace(returncode=code, stdout=b"", stderr=b"")


class InputShaperTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.state, self.home = self.root / "state", self.root / "home"
        self.launchctl = Launchctl()
        self.control = shaper.InputShaper(self.state, home=self.home, run=self.launchctl, uid=501)

    def install(self):
        self.control.binary.parent.mkdir(parents=True)
        self.control.binary.write_text("#!/bin/sh\n")

    def test_off_by_default_and_not_installed_until_built(self):
        status = self.control.status()
        self.assertEqual((status["state"], status["enabled"], status["can_enable"]), ("not_installed", False, False))
        with self.assertRaises(ValueError):
            self.control.set_enabled(True)
        self.assertFalse((self.state / "input-shaper.json").exists())
        self.install()
        status = self.control.status()
        self.assertEqual((status["state"], status["enabled"], status["can_enable"], status["can_disable"]), ("off", False, True, False))

    def test_on_writes_the_switch_and_loads_one_agent_and_off_removes_it(self):
        self.install()
        result = self.control.set_enabled(True)
        self.assertIn("Accessibility", result["message"])
        self.assertEqual(json.loads((self.state / "input-shaper.json").read_text())["enabled"], True)
        agent = plistlib.loads(self.control.agent.read_bytes())
        self.assertEqual(agent["Label"], "dev.egress-guard.input-shaper")
        self.assertEqual(agent["ProgramArguments"], [str(self.control.binary), "run", "--state", str(self.state)])
        self.assertEqual(agent["KeepAlive"], {"SuccessfulExit": False}, "a clean exit (the hotkey) is not restarted")
        self.assertEqual((agent["StandardOutPath"], agent["StandardErrorPath"]), ("/dev/null", "/dev/null"), "no logs")
        self.assertEqual(self.launchctl.calls[-1], ["launchctl", "bootstrap", "gui/501", str(self.control.agent)])
        self.assertEqual(self.control.status()["state"], "starting")
        (self.state / "input-shaper-status.json").write_text(json.dumps({"state": "needs_permission", "detail": "Allow it."}))
        self.assertEqual(self.control.status()["state"], "needs_permission")
        self.control.set_enabled(False)
        self.assertFalse(self.control.agent.exists(), "nothing starts at login while off")
        self.assertEqual(self.launchctl.calls[-1], ["launchctl", "bootout", "gui/501/dev.egress-guard.input-shaper"])
        self.assertEqual(self.control.status()["state"], "off")

    def test_a_failed_start_reads_as_off_and_can_be_retried(self):
        self.install()
        self.launchctl.fail_bootstrap = True
        with self.assertRaises(ValueError):
            self.control.set_enabled(True)
        status = self.control.status()
        self.assertEqual((status["enabled"], status["state"], status["can_enable"]), (False, "off", True))
        self.assertFalse(self.control.agent.exists(), "a refused agent must not start at the next login")

    def test_hotkey_off_reads_as_off(self):
        self.install()
        (self.state).mkdir(exist_ok=True)
        (self.state / "input-shaper.json").write_text(json.dumps({"enabled": False, "by": "hotkey"}))
        (self.state / "input-shaper-status.json").write_text(json.dumps({"state": "off", "detail": "Turned off with Control-Option-Command-Period."}))
        status = self.control.status()
        self.assertEqual(status["state"], "off")
        self.assertIn("Control-Option-Command-Period", status["detail"])

    def test_failed_load_is_reported(self):
        self.install()
        control = shaper.InputShaper(self.state, home=self.home, run=Launchctl(fail_bootstrap=True), uid=501)
        with self.assertRaises(ValueError):
            control.set_enabled(True)

    def test_malformed_or_oversized_files_read_as_off(self):
        self.install()
        self.state.mkdir(exist_ok=True)
        for content in ("{", "[]", json.dumps({"enabled": "yes"}), json.dumps({"enabled": True, "pad": "x" * 5000})):
            (self.state / "input-shaper.json").write_text(content)
            self.assertFalse(self.control.status()["enabled"], content[:20])

    def test_dashboard_routes_the_two_actions(self):
        class Policy:
            def __init__(self, *_): self.tracker_exceptions = {}
            def filter_decision(self, *_): return {}
        dependencies = {
            "guard": types.SimpleNamespace(Policy=Policy, STATE=self.state, POLICY=self.root / "policy.toml",
                                           SYSTEM_PROXY_PROCESS="p", norm_host=str.lower,
                                           learn_store=types.SimpleNamespace(feeds_dir=lambda: self.root)),
            "publicsuffix2": types.SimpleNamespace(get_tld=lambda host: host),
            "status": types.SimpleNamespace(health=lambda *_: None),
            "update_blocklists": types.SimpleNamespace(),
            "scanner_service": types.SimpleNamespace(ScannerController=lambda **_: types.SimpleNamespace(status=lambda: {})),
            "dashboard_insights": types.SimpleNamespace(HealthCache=lambda *_: types.SimpleNamespace(read=lambda *_: None),
                                                        Insights=lambda *_: None),
            "dashboard_overview": types.SimpleNamespace(Overview=lambda *_: None),
            "connection_observations": types.SimpleNamespace(ConnectionObservations=lambda _: None),
            "input_shaper": shaper,
        }
        with patch.dict(sys.modules, dependencies):
            core = load_module("shaper_dashboard_core", ADAPTER / "dashboard_core.py")
        app = core.Application(self.state, self.root / "policy.toml", self.state)
        app.input_shaper = self.control
        self.install()
        self.assertIn("on", app.action({"action": "input_shaper_on"})["message"])
        self.assertTrue(self.control.status()["enabled"])
        self.assertIn("off", app.action({"action": "input_shaper_off"})["message"])
        with self.assertRaises(ValueError):
            app.action({"action": "input_shaper_on", "extra": 1})


if __name__ == "__main__":
    unittest.main()
