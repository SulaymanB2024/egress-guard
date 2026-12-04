"""Gap #9 for the nightly classifier (learn/browser_classifier.py), through the companion's real telemetry.

The fixture is lab/data/learner-fixtures.json. Each case's requests go through browser/core/telemetry.js (request and
blocked, then drain, run in Node) and the learning store's merge (learn/store.py add_observations), and the classifier
reads them back as it does each night. The companion's beacons rule blocks cdn.widgetly.test/collect as a ping, while
the same address goes out as an image and a keepalive fetch: the classifier must propose a block for that exact host and
path. A sibling host serving the same path must not be blocked by it. Standard library and Node only (no model is trained):

    python3 -m unittest lab/test/test_classifier_fixture.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from learn import browser_classifier as bc, store  # noqa: E402

FIXTURE = json.loads((ROOT / "lab" / "data" / "learner-fixtures.json").read_text(encoding="utf-8"))
CASE = {c["id"]: c for c in FIXTURE["cases"]}
PIXEL, SIBLING = CASE["pixel:image (unlisted)"], CASE["sibling hosts: one path, two hosts (negative)"]
A, B, C, D = FIXTURE["sites"]
NODE = shutil.which("node")
REPLAY = r"""
const T = require(process.argv[1]);
const agg = T.create();
for (const e of JSON.parse(require("fs").readFileSync(0, "utf8"))) e.by ? T.blocked(agg, {...e, category: e.by}) : T.request(agg, e);
process.stdout.write(T.drain(agg) || "");
"""


def events(case: dict, sites: list[str], *, requests: bool = True, blocked: bool = True) -> list[dict]:
    """The case's requests on each site, as the worker hands them to telemetry.js."""
    out = []
    for site in sites:
        for r in (case["requests"] if requests else []) + (case.get("blocked", []) if blocked else []):
            out.append({"site": site, "party": case["party"], "host": r.get("host", case.get("host")), "type": r["type"],
                        "path": r["path"], "qnames": r.get("query", []), "ids": 0, "cookie": bool(r.get("cookie")),
                        **({"by": r["by"]} if "by" in r else {})})
    return out


@unittest.skipUnless(NODE, "needs Node for browser/core/telemetry.js")
class ThroughTelemetry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = store.connect(Path(self.tmp.name) / "learning.db")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def samples(self, evs: list[dict]) -> list[dict]:
        batch = subprocess.run([NODE, "-e", REPLAY, str(ROOT / "browser" / "core" / "telemetry.js")], input=json.dumps(evs),
                               capture_output=True, text=True, check=True).stdout
        store.add_observations(self.db, json.loads(batch)["observations"])
        return bc.build_dataset(bc.read_rows(self.db))

    def proposals(self, samples: list[dict]) -> list[dict]:
        # No threshold authorised (1.01) and no model score: only list evidence can propose anything.
        picked = bc.candidates(samples, [0.0] * len(samples), 1.01)
        return bc.record(None, picked, {}, version="20261204", dry_run=True)["entries"]

    def test_a_ping_blocked_endpoint_that_still_goes_out_as_image_and_fetch_is_blocked_on_its_exact_host(self):
        samples = self.samples(events(PIXEL, [A, B, C]))
        collect = next(s for s in samples if s["path"] == "/collect")
        self.assertEqual(collect["label"], 1, "the beacons list proved /collect is a collection endpoint")
        self.assertEqual(collect["gap_hosts"], {"cdn.widgetly.test": 3})
        self.assertEqual([(e["address"], e["tier"]) for e in self.proposals(samples)], [("cdn.widgetly.test/collect", "T2")],
                         "a rule for that host and path: the party's scripts and other hosts keep working")

    def test_a_sibling_host_elsewhere_does_not_widen_the_rule(self):
        samples = self.samples(events(PIXEL, [A, B, C]) + events(SIBLING, [D], blocked=False))
        self.assertEqual([e["address"] for e in self.proposals(samples)], ["cdn.widgetly.test/collect"])

    def test_a_block_on_one_host_and_a_pass_on_its_sibling_in_one_row_propose_nothing(self):
        samples = self.samples(events(SIBLING, [A, B, C]))
        self.assertEqual(self.proposals(samples), [], "the row mixes two hosts, so its block and its pass cannot be joined")

    def test_a_block_on_one_host_and_a_pass_on_its_sibling_on_other_sites_propose_nothing(self):
        samples = self.samples(events(SIBLING, [A, B], requests=False) + events(SIBLING, [C, D], blocked=False))
        collect = next(s for s in samples if s["path"] == "/collect")
        # What used to be enough: the party's /collect was list-blocked and also passed, on four sites.
        self.assertEqual((collect["label"], collect["party_sites"]), (1, 4))
        self.assertGreater(collect["passed"], 0)
        self.assertEqual(collect["gap_hosts"], {})
        self.assertEqual(self.proposals(samples), [])

    def test_a_passed_ping_leaves_the_request_type_unproved(self):
        evs = events(PIXEL, [A, B, C])
        evs += [{**e, "type": "ping", "by": None} for e in evs if e["type"] == "image"]
        evs = [{k: v for k, v in e.items() if not (k == "by" and v is None)} for e in evs]
        self.assertEqual(self.proposals(self.samples(evs)), [], "a ping got through, so which type /collect went out in is unknown")

    def test_an_endpoint_a_full_list_blocks_is_not_proposed_again(self):
        evs = [{**e, "by": "easyprivacy"} if "by" in e else e for e in events(PIXEL, [A, B, C])]
        self.assertEqual(self.proposals(self.samples(evs)), [])

    def test_one_site_is_not_enough(self):
        self.assertEqual(self.proposals(self.samples(events(PIXEL, [A]))), [])


if __name__ == "__main__":
    unittest.main()
