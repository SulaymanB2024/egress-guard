"""Benign set: stable Tranco domains minus anything a list ever carried, with the list IDs recorded."""
import json
import unittest
from datetime import date
from unittest.mock import patch

from learn_support import LearnCase
from learn import benign


def fake_tranco(rankings):
    """get(url) for the Tranco API and downloads. rankings: {list id: [domains in rank order]}."""
    by_date = {f"2026-{m:02d}-01": f"L{m:02d}" for m in range(1, 13)}

    def get(url):
        if "/api/lists/date/" in url:
            day = url.rsplit("/", 1)[1]
            lid = by_date.get(day)
            return json.dumps({"list_id": lid, "available": lid in rankings, "configuration": {"providers": ["x"]}}).encode()
        lid, top = url.split("/download/")[1].split("/")
        return "\n".join(f"{i + 1},{d}" for i, d in enumerate(rankings[lid][: int(top)])).encode()
    return get


class BenignTest(LearnCase):
    def setUp(self):
        super().setUp()
        sleeper = patch.object(benign.time, "sleep", lambda s: None)
        sleeper.start()
        self.addCleanup(sleeper.stop)

    def test_screen_drops_listed_and_flags_mixed(self):
        clean, mixed = benign.screen({"good.example", "ads.example", "mixed.example", "child.listed.example", "other.example"},
                                     {"ads.example", "t.mixed.example", "listed.example", "x.y.other.example"})
        self.assertEqual(clean, {"good.example", "mixed.example", "other.example"})  # child.listed.example sits under a listed parent
        self.assertEqual(mixed, {"mixed.example", "other.example"})

    def test_stable_needs_presence_in_enough_lists(self):
        ranks = [{"a.example": 1, "b.example": 2}, {"a.example": 3}, {"a.example": 2, "b.example": 5}]
        self.assertEqual(benign.stable(ranks, 3), {"a.example": 2.0})
        self.assertEqual(set(benign.stable(ranks, 2)), {"a.example", "b.example"})

    def test_build_stores_the_set_with_provenance(self):
        self.snap("feed", "tracker", "2026-01-01", ["bad.example", "t.mixed.example"])
        everyone = ["google.example", "mixed.example", "bad.example", "flaky.example"]
        rankings = {"L10": everyone, "L11": everyone, "L12": [d for d in everyone if d != "flaky.example"]}
        detail = benign.build(self.db, months=3, top=100, end=date(2026, 12, 15), get=fake_tranco(rankings))
        rows = dict(self.db.execute("SELECT domain, mixed FROM benign WHERE set_name='tranco-stable'").fetchall())
        self.assertEqual(rows, {"google.example": 0, "mixed.example": 1})  # flaky missed a list; bad.example is blocked
        self.assertEqual([m["list_id"] for m in detail["lists"]], ["L10", "L11", "L12"])
        stored = json.loads(self.db.execute("SELECT detail FROM datasets WHERE name='tranco-stable'").fetchone()[0])
        self.assertEqual((stored["kept"], stored["mixed"], stored["listed_excluded"]), (2, 1, 1))  # flaky was never stable; bad.example is the one dropped for being listed
        again = benign.build(self.db, months=3, top=100, end=date(2026, 12, 15), get=fake_tranco(rankings))  # rebuilding replaces, never duplicates
        self.assertEqual(again["kept"], 2)
        self.assertEqual(self.db.execute("SELECT count(*) FROM benign").fetchone()[0], 2)

    def test_unavailable_lists_are_skipped_and_none_at_all_is_an_error(self):
        with self.assertRaises(RuntimeError):
            benign.build(self.db, months=2, end=date(2026, 12, 15), get=fake_tranco({}))
        self.assertEqual([d.isoformat() for d in benign.month_starts(date(2026, 2, 10), 3)], ["2025-12-01", "2026-01-01", "2026-02-01"])


if __name__ == "__main__":
    unittest.main()
