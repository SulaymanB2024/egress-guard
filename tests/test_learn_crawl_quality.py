"""Evidence quality, durable queue, shadow qualification and frozen nightly (no network)."""
from contextlib import closing
import contextlib
import datetime
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import uuid
from unittest.mock import patch

from learn import health, id_nightly as crawl, nightly, store


def write_run(run, matrix, tokens=(), candidates=()):
    run.mkdir(parents=True, exist_ok=True)
    count = sum(all(v == "ok" for v in r["arms"].values()) for r in matrix)
    try:
        day = datetime.date.fromisoformat(run.name).isoformat()
    except ValueError:
        day = datetime.date.today().isoformat()
    (run / "run.json").write_text(json.dumps({"schema": 2, "runId": str(uuid.uuid4()), "day": day,
        "profilesRemoved": True, "rejectOnly": True,
        "trainingEligible": False, "matrix": matrix, "qualifiedTriplets": count, "plannedTriplets": len(matrix),
        "features": ["f"], "labelled": len(tokens)}))
    for file, rows in (("tokens.jsonl", tokens), ("shadow-endpoints.jsonl", candidates), ("requests.jsonl", ())):
        (run / file).write_text("\n".join(json.dumps(r) for r in rows))


def row(pub="publisher.example", b="ok"):
    return {"publisher": pub, "page": 0, "arms": {"A1": "ok", "A2": "ok", "B1": b}}


def token(kind="persistent", pub="publisher.example", heur=True, surface="query"):
    return {"site": pub, "page": 0, "party": "receiver.example", "third": True, "surface": surface,
        "key": "client", "len": 14, "kind": kind, "heur": heur, "f": [1.0]}


class CrawlQualityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_empty_file_missing_manifest_or_b_arm_not_success(self):
        (self.dir / "tokens.jsonl").touch()
        self.assertEqual(crawl.score_run(self.dir, None)["status"], "unavailable")
        write_run(self.dir, [row(b="timeout_or_failed")], [token()])
        result = crawl.score_run(self.dir, None)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["qualified_triplets"], 0)
        self.assertNotIn("rule", result)
        write_run(self.dir, [row()], [])
        self.assertEqual(crawl.score_run(self.dir, None)["status"], "unavailable")

    def test_complete_and_missing_cells_are_separate_and_denominators_honest(self):
        write_run(self.dir, [row(), row("other.example", "network_unavailable")], [token(), token("constant", heur=False), token(pub="other.example")])
        r = crawl.score_run(self.dir, None)
        self.assertEqual((r["status"], r["rows"], r["identifiers"], r["qualified_triplets"], r["planned_triplets"]), ("partial", 2, 1, 1, 2))
        self.assertEqual(r["rule"], {"precision": 1., "recall": 1., "f1": 1.})
        write_run(self.dir, [row()], [token("constant", heur=False)])
        r = crawl.score_run(self.dir, None)
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["rule"], {"precision": None, "recall": None, "f1": None})
        write_run(self.dir, [row()], [token("persistent", surface="header")])
        r = crawl.score_run(self.dir, None)
        self.assertEqual((r["status"], r["rows"], r["labelled_fields"]), ("partial", 0, 1))

    def test_queue_keeps_misses_refusals_and_legacy_zero_metrics_once(self):
        today = datetime.date.today()
        previous = today - datetime.timedelta(days=1)
        root = self.dir / "idcrawl"; old = root / previous.isoformat(); old.mkdir(parents=True)
        (old / "sites.txt").write_text("https://one.example/\nhttps://two.example/\n")
        (old / "tokens.jsonl").write_text("\n")
        (old / "run.json").write_text(json.dumps({"refused": {}}))
        with patch.dict(os.environ, {"EGRESS_LEARN_DB": str(self.dir / "learn.sqlite3")}):
            with closing(store.connect()) as db, db:
                db.execute("INSERT INTO metrics VALUES(?,?,?)", (previous.isoformat(), "idmodel.rule_precision", 0))
            with patch.object(crawl, "sample", return_value=["https://one.example/", "https://two.example/", "https://three.example/"]), \
                 patch.object(crawl, "availability", return_value="witness_unavailable"), patch.object(crawl, "run_crawl") as run:
                self.assertEqual(crawl.main([]), crawl.UNAVAILABLE)
                self.assertEqual(crawl.main([]), crawl.UNAVAILABLE)
                run.assert_not_called()
            state = json.loads((root / "pending.json").read_text())
            self.assertEqual(set(state["pending"]), {"one.example", "two.example", "three.example"})
            self.assertIn(previous.isoformat(), state["legacy_seeded"])
            self.assertEqual(state["finalized_status"], "unavailable")
            with closing(store.connect_readonly()) as db:
                self.assertFalse(db.execute("SELECT 1 FROM metrics WHERE name='idmodel.rule_precision'").fetchone())
                self.assertEqual(db.execute("SELECT value FROM metrics WHERE day=? AND name='idmodel.quality_unavailable'", (today.isoformat(),)).fetchone()[0], 1)
        crawl.finish_plan(state, ["one.example", "two.example"], {"matrix": [row("one.example"), row("two.example", "http_429")]})
        self.assertNotIn("one.example", state["pending"])
        self.assertFalse(state["pending"]["two.example"]["retry"])

    def test_cross_site_shape_requires_five_per_day_and_two_days(self):
        day = datetime.date.today()
        candidate = {"host": "receiver.example", "party": "receiver.example", "path": "/{word}", "method": "POST",
            "type": "XHR", "surface": "body", "key": "client", "shadowOnly": True, "crossSiteDay": True,
            "responseObserved": 5, "maxUnrelatedSharedPublishers": 5, "thirdParty": 5, "firstParty": 0, "attemptOnly": 0}
        write_run(self.dir / (day - datetime.timedelta(days=1)).isoformat(), [row()], [token()], [candidate])
        write_run(self.dir / day.isoformat(), [row()], [token()], [dict(candidate, maxUnrelatedSharedPublishers=4, crossSiteDay=False)])
        self.assertFalse(crawl.shadow_summary(self.dir, day)[0]["crossSiteRepeated"])

        write_run(self.dir / day.isoformat(), [row()], [token()], [candidate, dict(candidate, path="/private-name")])
        summary = crawl.shadow_summary(self.dir, day)
        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0]["crossSiteDays"], 2)
        self.assertTrue(summary[0]["crossSiteRepeated"])
        # Copying a previous run and changing its date is not fresh evidence.
        prev = self.dir / (day - datetime.timedelta(days=1)).isoformat()
        current = self.dir / day.isoformat()
        first = json.loads((prev / "run.json").read_text())
        first["day"] = day.isoformat()
        (current / "run.json").write_text(json.dumps(first))
        self.assertFalse(crawl.shadow_summary(self.dir, day)[0]["crossSiteRepeated"])

    def test_budget_reduces_capacity_without_dropping_scheduled_sites(self):
        day = datetime.date.today()
        roster = {f"site{i}.example": f"https://site{i}.example/" for i in range(25)}
        state = {"pending": {}}
        plan = crawl.make_plan(state, roster, day)
        self.assertEqual(len(plan),25)
        matrix = [row(site) if i < 6 else row(site,"skipped_budget") for i,site in enumerate(plan)]
        crawl.finish_plan(state, plan, {"matrix": matrix})
        self.assertEqual(state["capacity"],8)
        self.assertEqual(len(state["pending"]),19)
        self.assertEqual(len(crawl.make_plan(state, roster, day + datetime.timedelta(days=1))),8)

    def test_witness_missing_or_stale_never_online(self):
        layers = {k: {a: True for a in ("alive", "ready", "route_effective")} for k in ("dns", "proxy")}
        good = {"schema": 1, "state": "FULL", "availability": "online", "observed_at": 1000., "expires_at": 1090.,
                "boot_id": "boot", "wake_id": "wake", "observed_continuous_s": 500., "expires_continuous_s": 590.,
                "sleep_offset_s": 100., "layers": layers}
        kw = {"boot_id": "boot", "wake_id": "wake", "continuous_s": 510., "sleep_offset_s": 100.}
        self.assertTrue(crawl.fresh_online_receipt(good, 1010., **kw))
        for update in ({"state": "UNKNOWN"}, {"availability": "offline"}, {"wake_id": "old"}, {"expires_at": 1005.},
                       {"expires_continuous_s": 505.}, {"sleep_offset_s": 150.}):
            self.assertFalse(crawl.fresh_online_receipt({**good, **update}, 1010., **kw))

    def test_health_partial_preserves_valid_success_and_frozen_steps_do_not_run(self):
        file = self.dir / "health.json"; step = "learn.id_nightly"
        run = health.RunHealth((step,), file); run.start(step); run.finish(step, 0); run.complete()
        last = health.read_health(file)["steps"][step]["last_success_at"]
        calls = []
        def load(name):
            return SimpleNamespace(main=lambda args: calls.append((name,args)) or (health.PARTIAL if name == step else 0))
        steps = ("learn.domain_nightly", "learn.browser_nightly", step)
        with patch.object(nightly, "STEPS", steps), patch.object(nightly.importlib, "import_module", side_effect=load), patch.object(health, "health_path", return_value=file):
            self.assertEqual(nightly.main([]), 1)
        self.assertEqual(calls, [("learn.browser_nightly", ["--rollup-only"]), (step, [])])
        state = health.read_health(file)
        self.assertEqual(state["steps"][step]["status"], "partial")
        self.assertEqual(state["steps"][step]["last_success_at"], last)
        self.assertEqual(state["steps"]["learn.domain_nightly"]["status"], "frozen")

    def test_absent_witness_is_named_and_every_empty_night_is_marked_failed(self):
        empty = self.dir / "telemetry"; empty.mkdir()
        file = self.dir / "health.json"; step = "learn.id_nightly"
        env = {"EGRESS_LEARN_DB": str(self.dir / "learn.sqlite3"), "EGT_DIR": str(empty)}
        out = io.StringIO()
        with patch.dict(os.environ, env), patch.object(nightly, "STEPS", (step,)), \
             patch.object(health, "health_path", return_value=file), patch.object(crawl, "sample", return_value=["https://one.example/"]), \
             patch.object(crawl, "run_crawl") as run, contextlib.redirect_stdout(out):
            self.assertEqual(crawl.availability(), "witness_missing")
            self.assertEqual(nightly.main([]), 1)
            self.assertEqual(nightly.main([]), 1)  # same-day rerun keeps the reason
            run.assert_not_called()
            (empty / "protection-state.json").write_text("not json")
            (empty / "protection-state.json").chmod(0o600)
            self.assertEqual(crawl.availability(), "witness_unavailable")
        state = health.read_health(file)
        self.assertEqual((state["status"], state["steps"][step]["status"]), ("degraded", "unavailable"))
        self.assertEqual(state["steps"][step]["error_type"], "witness_missing")
        self.assertEqual(state["steps"][step]["runs_without_data"], 2)
        self.assertIsNone(state["steps"][step]["last_success_at"])
        self.assertIn("NIGHTLY FAILED: learn.id_nightly collected nothing (witness_missing); 2 run(s) in a row", out.getvalue())

    def test_crawl_where_every_page_failed_is_not_a_success(self):
        # December 5: the Mac was offline, all 75 page loads failed, and the night was logged as ok.
        env = {"EGRESS_LEARN_DB": str(self.dir / "learn.sqlite3")}
        def offline(_node, _sites, out):
            write_run(out, [{"publisher": "one.example", "page": 0, "arms": {a: "load_failed" for a in crawl.ARMS}}])
        with patch.dict(os.environ, env), patch.object(crawl, "sample", return_value=["https://one.example/"]), \
             patch.object(crawl, "availability", return_value="online"), patch.object(crawl, "find_node", return_value="node"), \
             patch.object(store, "free_gb", return_value=100.0), patch.object(crawl, "run_crawl", side_effect=offline):
            self.assertEqual(crawl.main([]), crawl.UNAVAILABLE)
        self.assertEqual(crawl.last_reason, "no_page_qualified")

    def test_empty_legacy_health_is_not_a_valid_last_success(self):
        file = self.dir / "health.json"; step = "learn.id_nightly"
        run = health.RunHealth((step,), file); run.start(step); run.finish(step,0); run.complete()
        with patch.object(health, "health_path", return_value=file):
            crawl.reconcile_legacy_health(datetime.date.today().isoformat())
            data = health.read_health(file)
        self.assertEqual(data["status"], "degraded")
        self.assertEqual(data["steps"][step]["status"], "unavailable")
        self.assertIsNone(data["steps"][step]["last_success_at"])


if __name__ == "__main__":
    unittest.main()
