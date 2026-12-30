"""What must be true for the background proxy to come back after a restart."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from egress_guard import cli


class Started(Exception):
    pass


class RunProxyGateTests(unittest.TestCase):
    def run_with(self, *, enforceable, ready):
        class FakePolicy:
            def __init__(self, *_):
                pass

            def enforceable(self):
                return enforceable

            def ready(self):
                return ready

        with tempfile.TemporaryDirectory() as folder, \
                patch.dict("os.environ", {"EGRESS_GUARD_DATA": folder,
                                          "EGRESS_GUARD_CONFIG": str(Path(folder) / "config.toml")}), \
                patch.object(cli, "Policy", FakePolicy), \
                patch.object(cli.os, "execv", side_effect=Started), \
                patch.object(cli.shutil, "which", return_value="/fixture/mitmdump"):
            cli.run_proxy()

    def test_one_damaged_optional_list_does_not_leave_apps_without_a_proxy(self):
        with self.assertRaises(Started):
            self.run_with(enforceable=True, ready=False)

    def test_without_threat_and_tracker_data_it_still_refuses(self):
        with self.assertRaisesRegex(ValueError, "refresh"):
            self.run_with(enforceable=False, ready=False)


if __name__ == "__main__":
    unittest.main()
