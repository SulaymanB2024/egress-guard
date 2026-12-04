import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {bitsFor, entropyOf, entropySources, fingerprintScore, linkability, suiteScore, costScore, surfaces, UNIQUE_BITS} from "../lib/score.mjs";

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
    {tracked: null, journey: "single", test: "c"}, {tracked: true, journey: "respawn", test: "d"}, {tracked: true, journey: "cross-site", test: "cookie-sync"}]);
  assert.deepEqual(s, {cases: 5, testable: 4, tracked: 3, protected: 1, crossSite: 2, respawn: 1, inconclusive: 1});
  assert.deepEqual(costScore([{ms: 30, sent: 10, blocked: 1}, {ms: 10, sent: 12, blocked: 1}, {ms: 20, sent: 11, blocked: 3}]), {loadMs: 20, requests: 11, blocked: 1, loads: 3});
});

test("linkability counts linked pairs by what separates them, and shows bits falling before the line is crossed", () => {
  const keys = Object.keys(attrs());
  const grid = (noise) => [0, 1, 2].flatMap((profile) => ["a", "b"].map((site) => ({profile, site, attributes: attrs(noise(profile, site))})));
  const none = linkability(grid(() => ({})), keys);
  assert.deepEqual([none.sites.linked, none.sites.pairs, none.profiles.linked, none.profiles.pairs], [3, 3, 12, 12]);
  assert.equal(none.profiles.rate, 1);
  // Per-profile noise on canvas, GPU and fonts: one profile still links across sites, fresh profiles no longer do.
  const perProfile = linkability(grid((profile) => ({"canvas.image": `c${profile}`, "gpu.unmaskedRenderer": `g${profile}`, "fonts.installed": [String(profile)]})), keys);
  assert.equal(perProfile.sites.rate, 1);
  assert.equal(perProfile.profiles.rate, 0);
  assert.ok(perProfile.profiles.medianBits < none.profiles.medianBits && perProfile.profiles.medianBits < UNIQUE_BITS);
  // Per-site noise breaks both.
  const perSite = linkability(grid((profile, site) => ({"canvas.image": `c${profile}${site}`, "gpu.unmaskedRenderer": `g${profile}${site}`, "fonts.installed": [site + profile]})), keys);
  assert.equal(perSite.sites.rate, 0);
  assert.equal(perSite.profiles.rate, 0);
});

test("a visit whose collector did not finish is left out of linkability, unless no visit finished", () => {
  const keys = Object.keys(attrs());
  const grid = [0, 1].flatMap((profile) => ["a", "b"].map((site) => ({profile, site, ran: true, attributes: attrs()})));
  grid[3] = {profile: 1, site: "b", ran: false, attributes: {"navigator.userAgent": "ua"}};
  const result = linkability(grid, keys);
  assert.equal(result.failedVisits, 1);
  assert.deepEqual([result.sites.linked, result.sites.pairs, result.profiles.linked, result.profiles.pairs], [1, 1, 2, 2]);
  const blocked = linkability(grid.map((g) => ({...g, ran: false, attributes: {"navigator.userAgent": "ua"}})), keys);
  assert.equal(blocked.failedVisits, 0);
  assert.equal(blocked.profiles.rate, 0, "scripts blocked everywhere: nothing links");
});

test("surfaces rank what the profile links rest on and count how many must stop matching", () => {
  const keys = Object.keys(attrs());
  const grid = (noise) => [0, 1, 2].flatMap((profile) => ["a", "b"].map((site) => ({profile, site, attributes: attrs(noise(profile))})));
  const plain = linkability(grid(() => ({})), keys).profiles.surfaces;
  assert.deepEqual(plain.rows.map((r) => [r.group, r.attribute]).slice(0, 3), [["canvas", "canvas.image"], ["user-agent", "navigator.userAgent"], ["fonts", "fonts.installed"]]);
  assert.equal(plain.total, Math.round(plain.rows.reduce((a, r) => a + r.bits, 0) * 10) / 10);
  assert.ok(plain.rows.every((r, i) => i === 0 || r.left <= plain.rows[i - 1].left), "what is left only falls");
  // 9.23 (canvas) + 8.66 (user agent) must go before the rest falls under 21.98.
  assert.equal(plain.cover, 2);
  assert.ok(plain.rows[0].left >= UNIQUE_BITS && plain.rows[1].left < UNIQUE_BITS);
  const noisy = linkability(grid((profile) => ({"canvas.image": `c${profile}`})), keys).profiles.surfaces;
  assert.equal(noisy.rows.some((r) => r.group === "canvas"), false, "per-profile canvas noise takes canvas out of the profile links");
  assert.equal(noisy.cover, 1);
  assert.equal(surfaces([]), null);
  assert.equal(surfaces([{groups: {screen: 4.847}, top: {screen: "display.screen"}}]).cover, 0, "already under the line");
});
