"""Shared fixtures for the learning-system tests: a throwaway store and a small synthetic label history."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from learn import store  # noqa: E402


class LearnCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = patch.dict(os.environ, {"EGRESS_LEARN_DB": str(Path(self.dir.name) / "learn.sqlite3")})
        env.start()
        self.addCleanup(env.stop)
        self.db = store.connect()
        self.addCleanup(self.db.close)

    P = ""  # "hist:" runs the same scenario on file-backed history instead of rows

    t1 = property(lambda self: f"{self.P}t1")
    o1 = property(lambda self: f"{self.P}o1")
    allow = property(lambda self: f"{self.P}t1-allow")

    def snap(self, source, kind, day, domains):
        if source.startswith("hist:"):
            return store.record_history(self.db, source, kind, domains, date=day)
        return store.record_snapshot(self.db, source, kind, domains, date=day)

    def add_benign(self, domains, mixed=(), set_name="tranco-stable"):
        with self.db:
            self.db.executemany("INSERT INTO benign(set_name, domain, rank, mixed) VALUES(?,?,?,?)",
                                [(set_name, d, float(i + 1), int(d in mixed)) for i, d in enumerate(domains)])

    def build_history(self):
        """Target t1 (an ad/tracker list, 10 names at the baseline), another list o1 and an allowlist, over four months.

        t1: 2026-01-01 baseline; 01-15 adds c.bad.example (a sibling of a listed owner) and x1abc.newowner.test (a new owner);
        02-01 adds late.other.test and drops f0; 03-01 adds five names at once (a 40% bulk import); 04-01 unchanged.
        o1 adds late.other.test on 01-20, twelve days before t1 does. The allowlist excepts fine.allow.test, then ok.allow.test.
        """
        base = ["a1.bad.example", "b1.bad.example"] + [f"f{i}.filler.example" for i in range(8)]
        self.snap(self.t1, "mixed", "2026-01-01", base)
        self.snap(self.t1, "mixed", "2026-01-15", base + ["c.bad.example", "x1abc.newowner.test"])
        second = [d for d in base if d != "f0.filler.example"] + ["c.bad.example", "x1abc.newowner.test", "late.other.test"]
        self.snap(self.t1, "mixed", "2026-02-01", second)
        bulk = [f"bulk{i}.imp.test" for i in range(5)]
        self.snap(self.t1, "mixed", "2026-03-01", second + bulk)
        self.snap(self.t1, "mixed", "2026-04-01", second + bulk)
        self.snap(self.o1, "tracker", "2026-01-01", ["old.other.test"])
        self.snap(self.o1, "tracker", "2026-01-20", ["old.other.test", "late.other.test"])
        self.snap(self.o1, "tracker", "2026-04-01", ["old.other.test", "late.other.test"])
        self.snap(self.allow, "benign", "2026-01-01", ["fine.allow.test"])
        self.snap(self.allow, "benign", "2026-02-10", ["fine.allow.test", "ok.allow.test"])
        self.add_benign([f"b{i}.benign{i}.test" for i in range(400)])  # one owner each, so the owner split has two sides
