// Gap #9 (unlisted reporting paths): what the companion's on-device learners decide when they see the lab's unlisted
// cases on three sites. The events come from lab/data/learner-fixtures.json; the nightly classifier's side is
// lab/test/test_classifier_fixture.py.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {createRequire} from "node:module";

const require = createRequire(import.meta.url);
const learner = require("../../browser/core/learner.js");
const decorations = require("../../browser/core/decorations.js");
const FIXTURE = JSON.parse(fs.readFileSync(new URL("../data/learner-fixtures.json", import.meta.url), "utf8"));
const at = (id) => FIXTURE.cases.find((c) => c.id === id);
const SITES = FIXTURE.sites.slice(0, 3);

test("an unlisted beacon endpoint on a party that also serves scripts is only stripped, so the visit report still arrives", () => {
  const c = at("pixel:image (unlisted)"), state = learner.createState();
  let learnedNow = null;
  for (const site of SITES) for (const r of c.requests) learnedNow = learner.observe(state, {site, party: c.party, type: r.type, cookie: r.cookie, now: 1}) || learnedNow;
  assert.equal(learnedNow, c.party, "the party is learned at three sites");
  assert.equal(state.parties[c.party].action, "strip", "a party pages load scripts from keeps working: cookies go, /collect stays reachable");
  // Which is why the endpoint needs a path-level rule from the nightly classifier (test_classifier_fixture.py).
});

test("even without the script, image pixels that carry the page address but no identifier count as page content", () => {
  const c = at("pixel:image (unlisted)"), beacons = c.requests.filter((r) => r.type !== "script");
  const state = learner.createState();
  for (const site of SITES) for (const r of beacons) learner.observe(state, {site, party: c.party, type: r.type, cookie: r.cookie, now: 1});
  assert.equal(state.parties[c.party].action, "strip", "learner.js counts an image without a query identifier as content");
  const xhrOnly = learner.createState();
  for (const site of SITES) learner.observe(xhrOnly, {site, party: c.party, type: "xmlhttprequest", cookie: true, now: 1});
  assert.equal(xhrOnly.parties[c.party].action, "block", "the same endpoint reached only by fetch is blocked");
});

test("a synced identifier reaching the partner from three sites is learned", () => {
  const c = at("cookie-sync:unlisted"), state = learner.createState();
  const learnedOn = SITES.map((site) => learner.observe(state, {site, party: c.party, type: c.requests[0].type, ids: ["d1c3a9f4e27b45c8a0b6"], now: 1}));
  assert.deepEqual(learnedOn, [null, null, c.party]);
  assert.equal(state.parties[c.party].action, "block");
});

test("an unknown link parameter carrying the same identifier to three destination sites is learned as a decoration", () => {
  const c = at("link-decoration:unknown parameter"), state = decorations.createState();
  let learned = [];
  for (const nav of c.navigations) {
    const found = decorations.candidates(`https://${nav.to}/lab/landing?${c.param}=4f9a1c7e2b8d6035ae11`);
    assert.equal(found.length, 1, "the value reads as an identifier");
    learned = learned.concat(decorations.observeNavigation(state, {from: nav.from, to: nav.to, found, now: 1}));
  }
  assert.ok(learned.some((hit) => (hit.name || hit) === c.param), JSON.stringify(learned));
});

test("a first-party collection path is invisible to every learner", () => {
  const c = at("first-party-proxy:disguised path"), state = learner.createState();
  for (const site of SITES) assert.equal(learner.observe(state, {site: c.host, party: c.host, type: "image", ids: ["d1c3a9f4e27b45c8a0b6"], now: 1}), null);
  assert.deepEqual(state.parties, {});
});
