"""Gap #9 for the nightly classifier (learn/browser_classifier.py): the lab's unlisted pixel case as telemetry rows.

The fixture is lab/data/learner-fixtures.json. The companion's beacons rule blocks cdn.widgetly.test/collect as a ping,
while the same address goes out as an image and a keepalive fetch. The classifier must propose a path-level block
for it even though the party also serves page scripts. Standard library only (no model is trained):

    python3 -m unittest lab/test/test_classifier_fixture.py
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from learn import browser_classifier as bc  # noqa: E402

FIXTURE = json.loads((ROOT / "lab" / "data" / "learner-fixtures.json").read_text(encoding="utf-8"))


def telemetry_rows(case: dict, sites: list[str]) -> list[dict]:
    """One telemetry row per site (browser/core/telemetry.js), as the companion would write it for this case."""
    rows = []
    for site in sites:
        features = {"types": {}, "hosts": {case["host"]: 0}, "paths": {}, "blocked_paths": {}, "blocked_by": {}, "id_cookie": 0}
        for r in case["requests"]:
            features["types"][r["type"]] = features["types"].get(r["type"], 0) + 1
            features["hosts"][case["host"]] += 1
            features["paths"][r["path"]] = features["paths"].get(r["path"], 0) + 1
            features["id_cookie"] += int(bool(r.get("cookie")))
        for b in case.get("blocked", []):
            features["types"][b["type"]] = features["types"].get(b["type"], 0) + 1
            features["blocked_paths"][b["path"]] = features["blocked_paths"].get(b["path"], 0) + 1
            features["blocked_by"][b["by"]] = features["blocked_by"].get(b["by"], 0) + 1
        rows.append({"site": site, "party": case["party"], "count": sum(features["types"].values()), "features": features})
    return rows


class UnlistedBeaconEndpoint(unittest.TestCase):
    case = next(c for c in FIXTURE["cases"] if c["id"] == "pixel:image (unlisted)")

    def test_a_ping_blocked_endpoint_that_still_goes_out_as_image_and_fetch_is_proposed_as_a_block(self):
        samples = bc.build_dataset(telemetry_rows(self.case, FIXTURE["sites"][:3]))
        collect = next(s for s in samples if s["path"] == "/collect")
        self.assertEqual(collect["label"], 1, "the beacons list proved /collect is a collection endpoint")
        self.assertTrue(collect["type_gap"])
        # No threshold authorised (1.01) and no model score: the list is the evidence.
        picked = bc.candidates(samples, [0.0] * len(samples), 1.01)
        self.assertEqual([(s["party"], s["path"]) for s in picked], [("widgetly.test", "/collect")])
        self.assertEqual(bc.tier_for(picked[0]), "T2", "a path rule: the party's scripts keep working")

    def test_an_endpoint_a_full_list_blocks_is_not_proposed_again(self):
        rows = telemetry_rows(self.case, FIXTURE["sites"][:3])
        for r in rows:
            r["features"]["blocked_by"] = {"easyprivacy": 1}
        self.assertEqual(bc.candidates(bc.build_dataset(rows), [0.0] * 2, 1.01), [])

    def test_one_site_is_not_enough(self):
        samples = bc.build_dataset(telemetry_rows(self.case, FIXTURE["sites"][:1]))
        self.assertEqual(bc.candidates(samples, [0.0] * len(samples), 1.01), [])


if __name__ == "__main__":
    unittest.main()
