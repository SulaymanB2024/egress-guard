import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {bitsFor, entropyOf, entropySources, fingerprintScore, suiteScore, costScore, UNIQUE_BITS} from "../lib/score.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

test("only the largest value in a correlation group counts", () => {
  const ua = entropyOf("navigator.userAgent").bits, canvas = entropyOf("canvas.image").bits;
  const result = bitsFor(["navigator.userAgent", "http.userAgent", "navigator.appVersion", "canvas.image", "canvas.pixels", "engine.globals"]);
  assert.equal(result.bits, Math.round((ua + canvas) * 10) / 10);
  assert.deepEqual(result.unknown, ["engine.globals"]);
});

test("every entropy entry cites a known source and names a real collector attribute", () => {
  const sources = entropySources();
  const collector = fs.readdirSync(path.join(here, "../collector/surfaces")).map((f) => fs.readFileSync(path.join(here, "../collector/surfaces", f), "utf8")).join("\n")
    + fs.readFileSync(path.join(here, "../lib/site.mjs"), "utf8");
  const data = JSON.parse(fs.readFileSync(path.join(here, "../data/entropy.json"), "utf8"));
  for (const [key, entry] of Object.entries(data.attributes)) {
    assert.ok(sources[entry.source], `${key}: unknown source ${entry.source}`);
    assert.ok(typeof entry.bits === "number" && entry.bits >= 0 && entry.bits < 25, `${key}: bits`);
    assert.ok(entry.group && entry.row, `${key}: group and row`);
    const [surface, name] = key.split(".");
    assert.ok(new RegExp(`\\b${name}\\b[:,]`).test(collector) || collector.includes(`"${key}"`), `${key}: no collector attribute named ${name} in ${surface}`);
  }
});

const attrs = (over = {}) => ({"canvas.image": "c1", "gpu.unmaskedRenderer": "g1", "fonts.installed": ["A"], "locale.timeZone": "Z",
  "display.screen": [1, 2], "navigator.userAgent": "ua", "navigator.connection": {rtt: 50}, ...over});

test("a fingerprint links two sites when enough identifying bits still match", () => {
  const score = fingerprintScore({first: attrs(), reload: attrs(), otherSite: attrs({"navigator.connection": {rtt: 100}}), freshProfile: attrs({"canvas.image": "c2", "gpu.unmaskedRenderer": "g2", "fonts.installed": ["B"]})});
  assert.equal(score.linkSites.links, true);
  assert.equal(score.linkSites.identical, false);
  assert.deepEqual(score.linkSites.differing, ["navigator.connection"]);
  assert.ok(score.linkSites.bits >= UNIQUE_BITS);
  assert.equal(score.linkProfiles.links, false, "with canvas, GPU and fonts changed, too few bits match");
});

test("values that change on reload are noise, not identity", () => {
  const score = fingerprintScore({first: attrs(), reload: attrs({"canvas.image": "noisy"}), otherSite: attrs({"canvas.image": "other"}), freshProfile: attrs()});
  assert.equal(score.rows["canvas.image"].reload, false);
  assert.equal(score.repeatable, Object.keys(attrs()).length - 1);
  assert.equal(score.groups.canvas, undefined, "noisy canvas does not count as exposed");
});

test("suite and cost summaries count what they claim", () => {
  const s = suiteScore([{tracked: true, journey: "cross-site", test: "a"}, {tracked: false, journey: "single", test: "b"},
    {tracked: null, journey: "single", test: "c"}, {tracked: true, journey: "respawn", test: "d"}, {tracked: true, journey: "single", test: "cookie-sync"}]);
  assert.deepEqual(s, {cases: 5, testable: 4, tracked: 3, protected: 1, crossSite: 2, respawn: 1, inconclusive: 1});
  assert.deepEqual(costScore([{ms: 30, sent: 10, blocked: 1}, {ms: 10, sent: 12, blocked: 1}, {ms: 20, sent: 11, blocked: 3}]), {loadMs: 20, requests: 11, blocked: 1, loads: 3});
});
