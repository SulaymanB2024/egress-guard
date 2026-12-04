"""Nightly failures stay visible without blocking independent steps or exposing browsing data."""
import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from learn import domain_nightly, domain_sources, health, nightly


class LearningHealthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "health.json"
        self.patch = patch("learn.health.health_path", return_value=self.path)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def run_steps(self, steps, load):
        with patch.object(nightly, "STEPS", steps), patch.object(nightly.importlib, "import_module", side_effect=load):
            with patch.object(nightly.traceback, "print_exc"), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return nightly.main([])

    def test_failure_preserves_last_success_and_later_steps_run(self):
        steps = ("learn.first", "learn.second")
        ok = SimpleNamespace(main=lambda _: 0)
        self.assertEqual(self.run_steps(steps, lambda _: ok), 0)
        first_success = health.read_health(self.path)["steps"][steps[0]]["last_success_at"]
        called = []

        def load(name):
            called.append(name)
            if name == steps[0]:
                raise ModuleNotFoundError("private-host.example is not available", name=name)
            return ok

        self.assertEqual(self.run_steps(steps, load), 1)
        state = health.read_health(self.path)
        self.assertEqual(called, list(steps))
        self.assertEqual(state["status"], "degraded")
        self.assertEqual(state["steps"][steps[0]]["error_type"], "ModuleNotFoundError")
        self.assertEqual(state["steps"][steps[0]]["last_success_at"], first_success)
        self.assertEqual(state["steps"][steps[1]]["status"], "ok")
        self.assertNotIn("private-host", self.path.read_text())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_failure_history_is_bounded_and_running_step_retains_success(self):
        for _ in range(health.MAX_FAILURES + 3):
            run = health.RunHealth(("learn.test",))
            run.start("learn.test")
            run.finish("learn.test", 2, "TestError")
            self.assertTrue(run.complete())
        self.assertEqual(len(health.read_health(self.path)["failures"]), health.MAX_FAILURES)
        run = health.RunHealth(("learn.test",))
        self.assertEqual(health.read_health(self.path)["status"], "running")
        run.start("learn.test")
        run.finish("learn.test", 0)
        self.assertFalse(run.complete())
        state = health.read_health(self.path)
        self.assertFalse(state["stale"])
        self.assertEqual(state["status"], "ok")
        later = health.read_health(self.path, now=state["completed_at"] + health.STALE_SECONDS + 1)
        self.assertTrue(later["stale"])

    def test_missing_corrupt_and_oversized_health_are_unavailable(self):
        self.assertEqual(health.read_health(self.path)["status"], "unavailable")
        for raw in ("{", "[]", "x" * (health.MAX_BYTES + 1),
                    json.dumps({"schema_version": 1, "status": "ok", "steps": {"x": []}})):
            self.path.write_text(raw)
            self.assertTrue(health.read_health(self.path)["stale"])

    def test_unwritable_health_does_not_skip_the_work_and_returns_failure(self):
        called = []
        with patch.object(health, "write_health", side_effect=OSError("private/path")):
            result = self.run_steps(("learn.one",), lambda _: SimpleNamespace(main=lambda _: called.append(1) or 0))
        self.assertEqual(result, 1)
        self.assertEqual(called, [1])

    def test_system_exit_failure_does_not_abort_other_steps(self):
        def stop(_):
            raise SystemExit(3)
        modules = {"learn.one": SimpleNamespace(main=stop), "learn.two": SimpleNamespace(main=lambda _: 0)}
        self.assertEqual(self.run_steps(tuple(modules), modules.__getitem__), 1)
        self.assertEqual(health.read_health(self.path)["steps"]["learn.two"]["status"], "ok")


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_live_wal_snapshot_is_standalone_repeatable_and_uri_safe(self):
        source = self.root / "live #? ledger.sqlite3"
        target = self.root / "copy #?.sqlite3"
        with contextlib.closing(sqlite3.connect(source)) as live:
            live.execute("PRAGMA journal_mode=WAL")
            live.execute("PRAGMA wal_autocheckpoint=0")
            live.execute("CREATE TABLE destinations(process, host, first_ts, last_ts, count)")
            for count in (1, 2):
                live.execute("DELETE FROM destinations")
                live.execute("INSERT INTO destinations VALUES('App','fixture.example',10,20,?)", (count,))
                live.commit()
                domain_sources.backup_sqlite(source, target)
                with contextlib.closing(sqlite3.connect(target)) as snapshot:
                    self.assertEqual(snapshot.execute("PRAGMA journal_mode").fetchone()[0], "delete")
                    self.assertEqual(snapshot.execute("SELECT count FROM destinations").fetchone()[0], count)
                hosts = {}
                self.assertEqual(domain_sources.read_ledger(target, hosts), 1)
                self.assertEqual(hosts["fixture.example"]["count"], count)
                self.assertFalse(Path(str(target) + "-wal").exists())
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertFalse(list(self.root.glob(".ledger-snapshot-*")))

    def test_failed_copy_keeps_previous_snapshot_and_closes_connections(self):
        source = self.root / "live.sqlite3"
        target = self.root / "copy.sqlite3"
        with contextlib.closing(sqlite3.connect(source)) as db:
            db.execute("CREATE TABLE marker(value)")
            db.execute("INSERT INTO marker VALUES(1)")
            db.commit()
        domain_sources.backup_sqlite(source, target)
        original = target.read_bytes()
        with self.assertRaises(sqlite3.OperationalError):
            domain_sources.backup_sqlite(self.root / "missing.sqlite3", target)
        self.assertEqual(target.read_bytes(), original)
        self.assertFalse(list(self.root.glob(".ledger-snapshot-*")))

    def test_nightly_input_failure_never_trains_from_yesterdays_copy(self):
        class Collected(Exception):
            pass
        with patch.dict(os.environ, {"EGRESS_LEARN_DB": str(self.root / "learn.sqlite3")}):
            work = domain_sources.domain_dir()
            previous = work / "ledger-copy.sqlite3"
            previous.write_bytes(b"a stale snapshot that must not become today's training input")
            with patch.object(domain_sources, "LEDGER", self.root / "missing.sqlite3"):
                with patch.object(domain_nightly, "run_model") as model, patch.object(domain_sources, "collect_hosts", side_effect=Collected) as collect:
                    with self.assertRaises(Collected):
                        domain_nightly.main(["--no-network", "--skip-model"])
                    self.assertIsNone(collect.call_args.args[0])
                    model.assert_not_called()
            self.assertFalse(list(work.glob(".ledger-input-*")))
            self.assertTrue(previous.exists())

    def test_snapshot_connections_close_even_when_backup_or_reader_raises(self):
        source = self.root / "live.sqlite3"
        handles = []

        class Tracked(sqlite3.Connection):
            was_closed = False
            def close(self):
                self.was_closed = True
                super().close()

        connect = sqlite3.connect
        def tracked(*args, **kwargs):
            conn = connect(*args, **kwargs, factory=Tracked)
            handles.append(conn)
            return conn

        with contextlib.closing(connect(source)) as db:
            db.execute("CREATE TABLE destinations(wrong_column)")
        with patch.object(domain_sources.sqlite3, "connect", side_effect=tracked):
            domain_sources.backup_sqlite(source, self.root / "copy.sqlite3")
            with self.assertRaises(sqlite3.OperationalError):
                domain_sources.read_ledger(self.root / "copy.sqlite3", {})
        self.assertTrue(handles)
        self.assertTrue(all(conn.was_closed for conn in handles))


if __name__ == "__main__":
    unittest.main()
