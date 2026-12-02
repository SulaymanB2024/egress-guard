"""Label history backfill: snapshot schedules, git and Wayback sources (no network: fetchers are patched), resumability."""
import gzip
import hashlib
import json
import unittest
import urllib.error
from datetime import date
from pathlib import Path
from unittest.mock import patch

from learn_support import LearnCase
from learn import history, labels, store

ADBLOCK_1 = "||ads.example^\n||tp.example^$third-party\n@@||fine.example^\n||path.example/x.js\n"
ADBLOCK_2 = ADBLOCK_1 + "||new.example^\n@@||fresh.example^\n"


class ScheduleTest(unittest.TestCase):
    def test_monthly_plus_recent_mondays_and_the_end_date(self):
        out = history.schedule(date(2026, 12, 1), months=2, weekly_weeks=2)
        self.assertEqual(out, sorted(set(out)))
        for expected in ("2026-10-01", "2026-11-01", "2026-12-01", "2026-11-30", "2026-11-23", "2026-11-16"):
            self.assertIn(date.fromisoformat(expected), out)
        self.assertEqual(out[-1], date(2026, 12, 1))
        self.assertTrue(all(d <= date(2026, 12, 1) for d in out))
        self.assertEqual(history.schedule(date(2026, 1, 15), months=0, weekly_weeks=0), [date(2026, 1, 1), date(2026, 1, 15)])


class GitBackfillTest(LearnCase):
    def feed(self):
        return history.Feed("hist:easyx", "tracker", "git", "GPL", "https://example/x", repo="o/r", prefix="easyx/", skip=("_hide",), parse="adblock")

    def fake_github(self, commits, texts):
        """commits: {until-date: sha}; texts: {sha: {path: text}}"""
        def github(path):
            if "/commits?" in path:
                day = path.split("until=")[1][:10]
                sha = max((d for d in commits if d <= day), default=None)
                return [{"sha": commits[sha], "commit": {"committer": {"date": sha + "T00:00:00Z"}}}] if sha else []
            sha = path.split("/git/trees/")[1].split("?")[0]
            blob = lambda p: hashlib.sha1(f"{sha}:{p}".encode()).hexdigest()  # noqa: E731
            return {"tree": [{"type": "blob", "path": p, "sha": blob(p)} for p in texts[sha]] + [{"type": "blob", "path": "easyx/readme.md", "sha": blob("r")}]}
        return github

    def test_snapshots_record_baseline_then_changes_and_exceptions(self):
        texts = {"a1b2c3d": {"easyx/a.txt": ADBLOCK_1, "easyx/a_hide.txt": "||hidden.example^\n"}, "e4f5a6b": {"easyx/a.txt": ADBLOCK_2}}
        fetched = []

        def http_get(url):
            fetched.append(url)
            sha, path = url.split("/o/r/")[1].split("/", 1)
            return texts[sha][path].encode()
        with patch.object(history, "github", self.fake_github({"2026-01-01": "a1b2c3d", "2026-02-01": "e4f5a6b"}, texts)), patch.object(history, "http_get", http_get):
            refs = history.backfill_git(self.db, self.feed(), [date(2026, 1, 1), date(2026, 1, 15), date(2026, 2, 1)], Path(self.dir.name) / "cache", lambda s: None)
        self.assertEqual([r["date"] for r in refs], ["2026-01-01", "2026-02-01"])  # 01-15 maps to the same commit: skipped
        self.assertEqual(store.baseline("hist:easyx"), {"ads.example", "tp.example"})
        rows = self.db.execute("SELECT date, domain, change FROM list_changes WHERE source='hist:easyx'").fetchall()
        self.assertEqual(rows, [("2026-02-01", "new.example", "add")])
        self.assertEqual(store.baseline("hist:easyx-allow"), {"fine.example"})
        allow = self.db.execute("SELECT domain, change FROM list_changes WHERE source='hist:easyx-allow'").fetchall()
        self.assertEqual(allow, [("fresh.example", "add")])
        self.assertEqual(self.db.execute("SELECT kind FROM list_sources WHERE source='hist:easyx-allow'").fetchone()[0], "benign")
        self.assertFalse(any("hide" in u for u in fetched), "cosmetic filter files are never fetched")
        self.assertEqual(len(fetched), 2, "each distinct file is fetched once")

    def test_unchanged_files_are_served_from_the_cache_and_a_rerun_resumes(self):
        texts = {"a1b2c3d": {"easyx/a.txt": ADBLOCK_1}}
        calls = []
        github = self.fake_github({"2026-01-01": "a1b2c3d"}, texts)
        cache = Path(self.dir.name) / "cache"
        with patch.object(history, "github", github), patch.object(history, "http_get", lambda u: calls.append(u) or ADBLOCK_1.encode()):
            history.backfill_git(self.db, self.feed(), [date(2026, 1, 1)], cache, lambda s: None)
            again = history.backfill_git(self.db, self.feed(), [date(2026, 1, 1)], cache, lambda s: None)
        self.assertEqual(again, [])  # already recorded
        self.assertEqual(len(calls), 1)


class WaybackBackfillTest(LearnCase):
    FEED = history.Feed("hist:wb", "malware", "wayback", "GPL", "https://raw.example/list.txt")

    def lists(self, n, extra=()):
        return "\n".join([f"h{i}.example" for i in range(n)] + list(extra)) + "\n"

    def test_captures_become_snapshots_truncated_ones_are_skipped_and_today_closes_the_chain(self):
        captures = [["timestamp", "digest"], ["20260101010101", "A"], ["20260101020202", "B"], ["20260201000000", "C"], ["20260301000000", "D"]]
        bodies = {"20260101020202": self.lists(1500), "20260201000000": self.lists(1500, ["new.example"]), "20260301000000": self.lists(10), "live": self.lists(1500, ["new.example", "live.example"])}

        def http_get(url):
            if "cdx/search" in url:
                self.assertIn("filter=statuscode:200", url)
                return json.dumps(captures).encode()
            for key, body in bodies.items():
                if key in url or (key == "live" and "web.archive.org" not in url):
                    return body.encode()
            raise AssertionError(url)
        log = []
        with patch.object(history, "http_get", http_get):
            refs = history.backfill_wayback(self.db, self.FEED, date(2025, 12, 1), date(2026, 3, 15), log.append)
        self.assertEqual([r["date"] for r in refs], ["2026-01-01", "2026-02-01", "2026-03-15"])
        self.assertTrue(any("truncated" in line for line in log))
        self.assertEqual(len(store.baseline("hist:wb")), 1500)
        adds = self.db.execute("SELECT date, domain FROM list_changes WHERE source='hist:wb' AND change='add' ORDER BY date, domain").fetchall()
        self.assertEqual(adds, [("2026-02-01", "new.example"), ("2026-03-15", "live.example")])
        self.assertEqual(labels.Labels(self.db).previous_snapshot("hist:wb", "2026-03-15"), "2026-02-01")

    def test_http_get_retries_and_decompresses(self):
        class Resp:
            def __init__(self, data): self.data = data
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return self.data
        attempts = []

        def urlopen(req, timeout=0):
            attempts.append(req.full_url)
            if len(attempts) == 1:
                raise urllib.error.URLError("reset")
            return Resp(gzip.compress(b"payload"))
        with patch("urllib.request.urlopen", urlopen), patch.object(history.time, "sleep", lambda s: None):
            self.assertEqual(history.http_get("https://x.example/f"), b"payload")
        self.assertEqual(len(attempts), 2)
        with patch("urllib.request.urlopen", lambda req, timeout=0: (_ for _ in ()).throw(urllib.error.HTTPError(req.full_url, 404, "nf", {}, __import__("io").BytesIO()))):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                history.http_get("https://x.example/missing")
            caught.exception.close()

    def test_status_summarises_gaps(self):
        self.snap("hist:s", "ad", "2026-01-01", ["a.example"])
        self.snap("hist:s", "ad", "2026-01-11", ["a.example", "b.example"])
        import io
        from contextlib import redirect_stdout
        out = io.StringIO()
        with redirect_stdout(out):
            history.status(self.db)
        self.assertIn("hist:s", out.getvalue())
        self.assertIn("max gap  10 d", out.getvalue())


if __name__ == "__main__":
    unittest.main()
