"""Synthetic local state exercises the legacy adapter's costly paths, without a live guard."""
from contextlib import closing
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock, patch


ADAPTER = Path(__file__).resolve().parents[1] / "macos/control-center"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


overview = load_module("reliability_overview", ADAPTER / "dashboard_overview.py")


class OverviewReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.state = Path(self.folder.name)
        self.now = datetime(2026, 12, 3, 12).timestamp()
        self.sources = {"tracker.example": "tracker-feed", "shared.example": "cname-feed",
                        "threat.example": "threat-intel"}
        self.view = overview.Overview(self.state, lambda: lambda host, process: self.sources.get(host),
                                      clock=lambda: self.now, telemetry=self.state / "telemetry.sqlite3")

    def test_cache_bounds_distinct_keys_and_expires_unused_entries(self):
        cache = overview.Cached(lambda: self.now, max_entries=4)
        for key in range(100):
            self.assertEqual(cache.get(key, 20, lambda: key), key)
            self.assertLessEqual(len(cache.values), 4)
        self.now += 21
        cache.get("fresh", 20, lambda: "ok")
        self.assertEqual(list(cache.values), ["fresh"])
        failed = Mock(side_effect=ValueError("fixture"))
        with self.assertRaises(ValueError):
            cache.get("failed", 20, failed)
        self.assertNotIn("failed", cache.values)

    def test_changing_counts_reuse_health_probes_and_do_not_mutate_prior_results(self):
        self.view._companion_layer = Mock(return_value={"id": "companion", "value": 1})
        self.view._dns_layer = Mock(return_value={"id": "dns", "value": 2})
        self.view._capture = Mock(return_value=(True, 0, False))
        self.view.today = Mock()
        first = None
        for blocked in range(100):
            self.view.today.return_value = {"available": True, "by_layer": {"proxy": blocked}}
            result = self.view.layers({"system_ok": True, "route_ok": True, "paused": False,
                                       "checked_at": blocked})
            self.assertEqual(result[1]["value"], blocked)
            first = first or result
        self.assertEqual(first[1]["value"], 0)
        self.assertEqual(len(self.view.cache.values), 1)
        self.view._dns_layer.assert_called_once()
        self.view._capture.assert_called_once()
        self.now += 21
        self.view.layers({"system_ok": True, "route_ok": True, "paused": False})
        self.assertEqual(self.view._dns_layer.call_count, 2)
        self.assertEqual(len(self.view.cache.values), 1)

    def test_learned_suffix_lookup_does_not_iterate_the_feed(self):
        class MembershipOnlySet(set):
            def __iter__(self):
                raise AssertionError("Scanning the learned feed is not a hostname lookup")

        learned = MembershipOnlySet(("tracker.example", "elsewhere.example"))
        classify = Mock(return_value="local-block")
        for host in ("tracker.example", "a.b.tracker.example"):
            self.assertEqual(overview.Overview._reason(host, "app", "tls", learned, classify), "learned")
        classify.assert_not_called()
        self.assertEqual(overview.Overview._reason("nottracker.example", "app", "tls", learned, classify), "yours")
        classify.assert_called_once()

    def test_dns_telemetry_replaces_partial_rows_in_every_reason_and_host_count(self):
        day = datetime.fromtimestamp(self.now).date().isoformat()
        with closing(sqlite3.connect(self.state / "ledger.sqlite3")) as db:
            db.execute("CREATE TABLE blocks(day TEXT, process TEXT, host TEXT, layer TEXT, count INTEGER)")
            db.executemany("INSERT INTO blocks VALUES(?,?,?,?,?)", [
                (day, "app", "tracker.example", "tls", 4),
                (day, "app", "shared.example", "tls", 2),
                (day, "dns", "threat.example", "dns-filter", 5),
                (day, "dns", "shared.example", "dns-filter", 3),
                (day, "dns", "learned.example", "dns-filter", 7),
                (day, "dns", "tracker.example", "dns-filter", 11),
            ])
            db.commit()
        feeds = self.state / "learn/feeds"
        feeds.mkdir(parents=True)
        (feeds / "learned-dns-T2.txt").write_text("learned.example\n")
        with closing(sqlite3.connect(self.state / "telemetry.sqlite3")) as db:
            db.execute("CREATE TABLE day_counts(day TEXT, key TEXT, value INTEGER)")
            db.executemany("INSERT INTO day_counts VALUES(?,?,?)",
                           [(day, "dns_blocked", 100), (day, "threat_dns_blocked", 12)])
            db.commit()
        result = self.view.today()
        reasons = {row["key"]: row["count"] for row in result["reasons"]}
        self.assertEqual(result["by_layer"], {"proxy": 6, "dns": 100})
        self.assertEqual(reasons, dict(threats=12, trackers=4, cloaked=2, learned=0, yours=0, dns=88, other=0))
        self.assertEqual(sum(reasons.values()), result["blocked"])
        self.assertEqual({row["host"]: row["count"] for row in result["top"]},
                         {"tracker.example": 4, "shared.example": 2})
        self.assertEqual(result["distinct_hosts"], 2)
        # Without the independent log, partial ledger rows remain visible.
        (self.state / "telemetry.sqlite3").unlink()
        fallback = self.view._compute_today()
        self.assertEqual(fallback["by_layer"], {"proxy": 6, "dns": 26})
        self.assertEqual(sum(row["count"] for row in fallback["reasons"]), fallback["blocked"])


class PolicyLoadTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.state = Path(self.folder.name) / "state"
        self.state.mkdir(mode=0o700)
        (self.state / "blocklists").mkdir()
        self.policy = self.state.parent / "policy.toml"
        self.policy.write_text("[block]\n")
        self.feeds = self.state.parent / "configured-learning/feeds"
        self.feeds.mkdir(parents=True)

        class FixturePolicy:
            def __init__(self, *_):
                self.tracker_exceptions = {}

            def reload_filter_settings(self, *_):
                pass

            def filter_decision(self, *_):
                return {"decision": "allowed", "source": "no-match", "can_allow": True}

        self.base_policy = FixturePolicy
        self.guard = types.SimpleNamespace(Policy=FixturePolicy, SYSTEM_PROXY_PROCESS="system-proxy",
                                           norm_host=lambda value: value.strip().lower(),
                                           learn_store=types.SimpleNamespace(feeds_dir=lambda: self.feeds))
        dependencies = {
            "guard": self.guard,
            "publicsuffix2": types.SimpleNamespace(get_tld=lambda host: host.rsplit(".", 1)[-1]),
            "status": types.SimpleNamespace(health=lambda *_: None),
            "update_blocklists": types.SimpleNamespace(),
            "scanner_service": types.SimpleNamespace(ScannerController=lambda **_: types.SimpleNamespace(status=lambda: {})),
            "dashboard_insights": types.SimpleNamespace(
                HealthCache=lambda *_: types.SimpleNamespace(read=lambda *_: None),
                Insights=lambda *_: types.SimpleNamespace(lookup=lambda _: {})),
            "dashboard_overview": overview,
            "connection_observations": types.SimpleNamespace(ConnectionObservations=lambda _: None),
        }
        with patch.dict(sys.modules, dependencies):
            self.core = load_module("reliability_core", ADAPTER / "dashboard_core.py")
        self.app = self.core.Application(self.state, self.policy, self.state)
        for name, value in (("_proxy_checks", ([], True, True, True)), ("_filters", []),
                            ("_canaries", []), ("_maintenance", []), ("_security", [])):
            setattr(self.app, name, Mock(return_value=value))

    def test_canonical_activity_filter_preserves_sensitive_name_checks(self):
        with patch.object(self.core, "dns_host", side_effect=AssertionError("unexpected normalization")):
            for host in ("printer.local", "service.home.arpa", "host.invalid", "host.internal",
                         "token.canarytokens.com", "nested.token.canarytokens.net",
                         "a" * 24 + ".service.example", "short." + "7" * 24 + ".example"):
                with self.subTest(host=host):
                    self.assertIsNone(self.core.activity_host(host))
            for host in ("service.example", "a.b-c.example", "canarytokens.org", "a" * 23 + ".example"):
                with self.subTest(host=host):
                    self.assertEqual(self.core.activity_host(host), host)

    def test_noncanonical_names_use_the_existing_normalizer(self):
        for host, expected in (
            ("A.Example.", "a.example"), ("bücher.example", "xn--bcher-kva.example"),
            ("service.1a", "service.1a"), ("example", None), ("local.", None),
            ("HOST.LOCAL.", None), ("TOKEN.CANARYTOKENS.ORG.", None),
            ("127.0.0.1", None), ("::1", None), ("a" * 64 + ".example", None),
            ("a..example", None), ("a_b.example", None), (None, None), (11, None),
        ):
            with self.subTest(host=host), patch.object(self.core, "dns_host", wraps=self.core.dns_host) as check:
                self.assertEqual(self.core.activity_host(host), expected)
                check.assert_called_once_with(host)

    def test_slow_policy_build_never_holds_settings_lock_at_any_entrypoint(self):
        for entrypoint in ("domain", "classifier", "block"):
            with self.subTest(entrypoint=entrypoint):
                entered, release, status_done = threading.Event(), threading.Event(), threading.Event()
                errors = []

                class SlowPolicy(self.base_policy):
                    def __init__(self, *args):
                        entered.set()
                        if not release.wait(2):
                            raise TimeoutError("test did not release constructor")
                        super().__init__(*args)

                self.guard.Policy = SlowPolicy
                self.app.policy = None

                def request():
                    try:
                        if entrypoint == "domain":
                            self.app.domain("fixture.example")
                        elif entrypoint == "classifier":
                            self.app._classifier()
                        else:
                            self.app.action({"action": "block", "host": "fixture.example"})
                    except Exception as error:
                        errors.append(error)

                def status_and_resume():
                    try:
                        self.app.status()
                        self.app.action({"action": "resume"})
                        status_done.set()
                    except Exception as error:
                        errors.append(error)

                builder = threading.Thread(target=request)
                reader = threading.Thread(target=status_and_resume)
                builder.start()
                try:
                    self.assertTrue(entered.wait(1))
                    reader.start()
                    self.assertTrue(status_done.wait(.5), "policy parsing blocked status/settings")
                finally:
                    release.set()
                    builder.join(2)
                    if reader.ident:
                        reader.join(2)
                self.assertFalse(builder.is_alive())
                self.assertFalse(reader.is_alive())
                self.assertEqual(errors, [])

    def test_unchanged_policy_reuses_parse_and_failed_rebuild_keeps_previous_snapshot(self):
        first = self.app._policy()
        self.assertIs(self.app._policy(), first)
        original_stamp = self.app.policy_stamp
        self.policy.write_text('[block]\nallow=["owner.example"]\n')
        constructor = Mock(side_effect=ValueError("fixture parse failure"))
        constructor.filter_decision = Mock()
        self.guard.Policy = constructor
        with self.assertRaises(ValueError):
            self.app._policy()
        self.assertIs(self.app.policy, first)
        self.assertEqual(self.app.policy_stamp, original_stamp)
        self.guard.Policy = self.base_policy
        self.assertIsNot(self.app._policy(), first)
        self.assertIn("owner.example", self.app.protected)

    def test_learned_only_edits_and_off_switch_invalidate_the_actual_store_path(self):
        feeds = self.feeds  # Deliberately outside app.state, as with EGRESS_LEARN_DB.
        feed = feeds / "learned-proxy-T2.txt"
        off = feeds / "OFF"

        class LearnedPolicy(self.base_policy):
            def __init__(self, *args):
                super().__init__(*args)
                self.names = set(feed.read_text().splitlines()) if feed.exists() and not off.exists() else set()

            def filter_decision(self, host, process):
                if host in self.names:
                    return {"decision": "blocked", "source": "learned-app", "can_allow": True}
                return super().filter_decision(host, process)

        self.guard.Policy = LearnedPolicy
        self.assertEqual(self.app.domain("learned.example")["decision"], "allowed")
        feed.write_text("learned.example\n")
        self.assertEqual(self.app.domain("learned.example")["decision"], "blocked")
        off.touch()
        self.assertEqual(self.app.domain("learned.example")["decision"], "allowed")
        off.unlink()
        self.assertEqual(self.app.domain("learned.example")["decision"], "blocked")
        feed.unlink()
        self.assertEqual(self.app.domain("learned.example")["decision"], "allowed")


if __name__ == "__main__":
    unittest.main()
