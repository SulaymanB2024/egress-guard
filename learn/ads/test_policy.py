"""Deterministic, generated controls only; never evidence for real promotion."""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import subprocess
import unittest
from train import FEATURES, fit, metrics, novel_review_metrics, score, split_sites
from policy import blank, update, rid, valid_selector, valid_host


def f(*names):
    return {k: k in names for k in FEATURES}


def fixtures():
    out = []
    for i in range(20):
        group = f"example{i}.test"
        for j, (features, weak, guard) in enumerate(((f("disclosureText", "adClick", "media", "link", "peerCard"), 1, True),
                (f("slotMarker", "adFrame", "iabSize", "externalFrame"), 1, True),
                (f("disclosureGenerated", "peerCard", "media", "link"), 1, False),
                (f("media", "link", "peerCard"), 0, False),
                (f("disclosureText", "link"), 0, False),
                (f("iabSize", "emptyBox"), None, False))):
            out.append({"id": f"{group}/{j}", "group": group, "kind": "fixture", "f": features, "weak": weak, "guard": guard})
    return out


def mock_report(qualified=True):
    # Pure unit input exercising the transition, not a claim of real evidence.
    return {"qualified": qualified, "testHuman": {"positiveSites": 3, "tp": 62, "fp": 0, "unknownPredictions": 0}}


class TrainingTests(unittest.TestCase):
    def test_site_holdout_and_fixture_never_qualifies(self):
        rows = fixtures()
        split = split_sites(rows)
        self.assertFalse(set(split["train"]) & set(split["test"]))
        self.assertFalse(set(split["train"]) & set(split["dev"]))
        self.assertFalse(set(split["test"]) & set(split["dev"]))
        model, report = fit(rows, {r["id"]: r["weak"] for r in rows})
        self.assertEqual(len(report["comparison"]), 4)
        self.assertTrue(report["testWeak"]["tp"])
        self.assertFalse(report["qualified"])
        root = pathlib.Path(__file__).resolve().parents[2]
        script = 'const M=require("./browser/core/ad-model.js");let data="";process.stdin.on("data",x=>data+=x);process.stdin.on("end",()=>{const d=JSON.parse(data);console.log(JSON.stringify(d.rows.map(r=>M.score(r.f,d.model))))});'
        got = json.loads(subprocess.check_output(["node", "-e", script], input=json.dumps({"model": model, "rows": rows[:6]}).encode(), cwd=root))
        for actual, row in zip(got, rows[:6]):
            self.assertAlmostEqual(actual, score(model, row), places=12)

    def test_external_holdout_never_uses_fit_or_dev_sites(self):
        rows = fixtures()
        split = split_sites(rows)
        observations = [{**rows[0], "kind":"public", "id":"train-extra", "group":split["train"][0]},
                        {**rows[0], "kind":"public", "id":"dev-extra", "group":split["dev"][0]},
                        {**rows[0], "kind":"public", "id":"test-extra", "group":split["test"][0]}]
        _, report = fit(rows, {}, observations)
        self.assertEqual(report["externalHoldout"]["rows"], 1)
        self.assertEqual(report["humanHoldout"], "fresh-observations")
        self.assertFalse(report["qualified"])

    def test_unknown_is_not_negative_or_confirmed(self):
        rows = fixtures()
        model = {"kind": "heuristic"}
        x = metrics(rows, model, .5, {})
        self.assertEqual(x["fp"], 0)
        self.assertEqual(x["tp"], 0)
        self.assertGreater(x["unknownPredictions"], 0)
        self.assertIsNone(x["precision"])
        self.assertIsNone(x["zeroErrorLower95"])


    def test_novel_review_deduplicates_and_requires_standard_reference(self):
        base = {"group":"public.example","host":"www.public.example","page":"p","kind":"public","arm":"standard","selector":"div.ad-card","referenceMeasured": True,"listMatch":False,"guard":True,"f":f("disclosureText","adClick")}
        rows=[{**base,"id":"a"},{**base,"id":"repeat"},{**base,"id":"stock","arm":"chrome"},{**base,"id":"listed","listMatch":True},{**base,"id":"unknown-ref","referenceMeasured":False}]
        model={"kind":"heuristic","threshold":.95}
        result=novel_review_metrics(rows,model,{"a":1,"repeat":1,"stock":1,"listed":1})
        self.assertEqual((result["tp"],result["predictions"]),(1,1))
        self.assertEqual(novel_review_metrics(rows,model,{"a":1})["unknownPredictions"],1)
        self.assertEqual(novel_review_metrics(rows,model,{"a":1,"repeat":0})["fp"],1)


class LedgerTests(unittest.TestCase):
    day = dt.date(2026, 12, 5)
    model = {"schema": 1, "kind": "heuristic", "features": list(FEATURES), "threshold": .95}
    host = "public.example"
    selector = "div.sponsored-card"

    def row(self, i, **kw):
        return {"id": f"local-{i}", "group": self.host, "host": self.host, "kind": "public", "arm": "standard", "day": (self.day + dt.timedelta(days=i)).isoformat(), "snapshot": f"snapshot-{i}", "selector": self.selector, "f": f("disclosureText", "adClick"), "weak": 1, "guard": True, "listMatch": False, "referenceMeasured": True, "allMatchesObserved": True, "layoutVerified": True, **kw}

    def history(self):
        state, _, _ = update(blank(), self.model, mock_report(), [self.row(0)], {"local-0": 1}, self.day, consumer_ready=True)
        rows = [self.row(i) for i in range(8)]
        reviews = {r["id"]: 1 for r in rows}
        return state, rows, reviews

    def test_no_promotion_without_shadow_time_and_consumer(self):
        state, rows, reviews = self.history()
        for d, q, off, ready in [(6, True, False, True), (7, False, False, True), (7, True, True, True), (7, True, False, False)]:
            import copy
            _, _, feed = update(copy.deepcopy(state), self.model, mock_report(q), rows, reviews, self.day+dt.timedelta(days=d), off=off, consumer_ready=ready)
            self.assertEqual(feed["sites"], {})
        state, _, feed = update(state, self.model, mock_report(), rows, reviews, self.day+dt.timedelta(days=7), consumer_ready=True)
        self.assertEqual(len(feed["sites"][self.host]), 1)
        self.assertEqual(feed["sites"][self.host][0]["tier"], "T1")
        _, _, feed = update(state, self.model, mock_report(), [], {}, self.day+dt.timedelta(days=10), consumer_ready=True)
        self.assertEqual(feed["sites"], {})  # stale

    def test_every_match_and_unknown_guard(self):
        for row_override, label in [({"allMatchesObserved": False},1), ({"guard": False},1), ({"layoutVerified": False},1), ({},None), ({},0)]:
            state, rows, reviews = self.history()
            extra = self.row(3, id="extra", **row_override)
            rows.append(extra)
            if label is not None:
                reviews["extra"] = label
            _, _, feed = update(state, self.model, mock_report(), rows, reviews, self.day+dt.timedelta(days=7), consumer_ready=True)
            self.assertEqual(feed["sites"], {})

    def test_demotion_and_model_change(self):
        import copy
        base, rows, reviews = self.history()
        for action in ("breakage", "undo", "allow"):
            state = copy.deepcopy(base)
            state["feedback"].append({"action":action,"host":self.host,"day":(self.day+dt.timedelta(days=5)).isoformat()})
            state, _, feed = update(state,self.model,mock_report(),rows,reviews,self.day+dt.timedelta(days=7),consumer_ready=True)
            self.assertEqual(feed["sites"], {})
            entry=state["rules"][rid(self.host,self.selector)]
            self.assertEqual(entry["permanent"],action!="breakage")
        _,_,feed=update(base,{**self.model,"threshold":.9},mock_report(),rows,reviews,self.day+dt.timedelta(days=7),consumer_ready=True)
        self.assertEqual(feed["sites"], {})

    def test_feedback_with_absent_observation_never_reissues(self):
        state,rows,reviews=self.history()
        today=self.day+dt.timedelta(days=7)
        state,_,feed=update(state,self.model,mock_report(),rows,reviews,today,consumer_ready=True)
        self.assertTrue(feed["sites"])
        state["feedback"].append({"action":"undo","host":self.host,"day":today.isoformat()})
        state,_,feed=update(state,self.model,mock_report(),[],{},today,consumer_ready=True)
        self.assertFalse(feed["sites"])

    def test_partial_replay_cannot_clean_conflicting_day(self):
        state,rows,reviews=self.history()
        today=self.day+dt.timedelta(days=7)
        extra=self.row(3,id="ambiguous")
        state,_,feed=update(state,self.model,mock_report(),rows+[extra],reviews,today,consumer_ready=True)
        self.assertFalse(feed["sites"])
        for _ in range(3):
            state,_,feed=update(state,self.model,mock_report(),rows,reviews,today,consumer_ready=True)
            self.assertFalse(feed["sites"])

    def test_historical_rows_cannot_pre_age_shadow(self):
        _, rows, reviews = self.history()
        _,_,feed=update(blank(),self.model,mock_report(),rows,reviews,self.day+dt.timedelta(days=7),consumer_ready=True)
        self.assertEqual(feed["sites"], {})

    def test_selector_parity(self):
        self.assertTrue(valid_selector('div.sponsored-card'))
        self.assertTrue(valid_selector('li[data-component="paid-card"]'))
        for s in ('main.foo','div','div.sponsored-card,main','div.abcdef012345','div.foo:has(a)'):
            self.assertFalse(valid_selector(s))
        self.assertTrue(valid_host(self.host))
        self.assertFalse(valid_host('127.0.0.1'))


if __name__ == "__main__":
    unittest.main()
