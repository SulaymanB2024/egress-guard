"use strict";
// Shadow -> promote -> demote for learned decisions (browser/core/tiers.js).
const test = require("node:test");
const assert = require("node:assert/strict");
const T = require("../../browser/core/tiers.js");

const NOW = Date.UTC(2026, 11, 1, 12, 0, 0), DAY = 86400000, MIN = 60000;

test("a learned decision starts in shadow and acts nowhere", () => {
  const s = T.createState();
  const d = T.propose(s, {kind: "party", subject: "t.example", max: "T2", now: NOW});
  assert.equal(d.tier, "T0");
  assert.equal(T.fire(s, "party:t.example", "a.example", NOW), "T0", "it fires in shadow");
  assert.deepEqual(T.enforced(s, "party"), []);
  assert.deepEqual(T.counts(s), {shadow: 1, active: 0, demoted: 0, undone: 0, byKind: {party: {shadow: 1, active: 0, demoted: 0, undone: 0}}});
  assert.equal(T.propose(s, {kind: "nope", subject: "x", now: NOW}), null);
  assert.equal(T.propose(s, {kind: "party", subject: "x.example", max: "T0", now: NOW}), null, "a ceiling of shadow is no decision");
});

test("seven clean days with at least one firing promote one tier at a time, up to the ceiling", () => {
  const s = T.createState();
  T.propose(s, {kind: "party", subject: "t.example", max: "T2", now: NOW});
  T.propose(s, {kind: "param", subject: "mc_xid", max: "T1", now: NOW});
  assert.deepEqual(T.tick(s, NOW + 8 * DAY), [], "never fired: nothing earned");
  T.fire(s, "party:t.example", "a.example", NOW + DAY);
  T.fire(s, "param:mc_xid", "b.example", NOW + DAY);
  assert.deepEqual(T.tick(s, NOW + 6 * DAY), [], "six days are not enough");
  const first = T.tick(s, NOW + 7 * DAY);
  assert.deepEqual(first.map((c) => `${c.key} ${c.from}->${c.to}`), ["party:t.example T0->T1", "param:mc_xid T0->T1"]);
  assert.deepEqual(T.enforced(s, "party"), [{subject: "t.example", tier: "T1", off: []}]);
  // The next step needs its own week at T1, with a firing in it.
  assert.deepEqual(T.tick(s, NOW + 14 * DAY), [], "no firing at T1 yet");
  T.fire(s, "party:t.example", "a.example", NOW + 8 * DAY);
  T.fire(s, "param:mc_xid", "b.example", NOW + 8 * DAY);
  assert.deepEqual(T.tick(s, NOW + 14 * DAY).map((c) => `${c.key} ${c.to}`), ["party:t.example T2"], "a decoration stops at its T1 ceiling");
  assert.equal(T.counts(s).active, 2);
});

test("a ceiling only comes down: a party that turns out to serve content drops from T2 to T1", () => {
  const s = T.createState();
  const d = T.propose(s, {kind: "party", subject: "t.example", max: "T2", now: NOW});
  d.tier = "T2";
  T.propose(s, {kind: "party", subject: "t.example", max: "T1", now: NOW + DAY});
  assert.equal(d.max, "T1");
  assert.equal(d.tier, "T1");
  T.propose(s, {kind: "party", subject: "t.example", max: "T2", now: NOW + 2 * DAY});
  assert.equal(d.max, "T1", "never raised again");
});

test("one breakage signal lifts the decision on that site at once and restarts its clock; two in a week demote everywhere", () => {
  const s = T.createState();
  const d = T.propose(s, {kind: "party", subject: "t.example", max: "T2", now: NOW});
  d.tier = "T2";
  T.fire(s, "party:t.example", "a.example", NOW);
  T.fire(s, "party:t.example", "b.example", NOW);
  const one = T.breakage(s, {site: "a.example", now: NOW + MIN, signal: "pause"});
  assert.deepEqual(one.map((c) => c.action), ["site"]);
  assert.equal(T.tierOn(d, "a.example"), "T0", "lifted where it broke");
  assert.equal(T.tierOn(d, "b.example"), "T2", "still acting elsewhere");
  assert.deepEqual(T.enforced(s, "party"), [{subject: "t.example", tier: "T2", off: ["a.example"]}]);
  assert.equal(d.since, NOW + MIN, "clock restarted");
  // The same incident on the same site (a pause, then a reload) counts once.
  assert.deepEqual(T.breakage(s, {site: "a.example", now: NOW + 2 * MIN}), []);
  const two = T.breakage(s, {site: "b.example", now: NOW + 3 * MIN});
  assert.deepEqual(two.map((c) => `${c.action} ${c.from}->${c.to}`), ["demote T2->T0"]);
  assert.deepEqual(T.enforced(s, "party"), [], "demoted everywhere");
  T.fire(s, "party:t.example", "c.example", NOW + 10 * DAY);
  assert.deepEqual(T.tick(s, NOW + 30 * DAY), [], "a demoted decision is never promoted again");
  assert.deepEqual(T.counts(s), {shadow: 0, active: 0, demoted: 1, undone: 0, byKind: {party: {shadow: 0, active: 0, demoted: 1, undone: 0}}});
});

test("breakage implicates only decisions that fired on that site recently; signals a week apart do not add up", () => {
  const s = T.createState();
  T.propose(s, {kind: "party", subject: "here.example", now: NOW});
  T.propose(s, {kind: "party", subject: "elsewhere.example", now: NOW});
  T.propose(s, {kind: "party", subject: "earlier.example", now: NOW});
  T.fire(s, "party:here.example", "a.example", NOW);
  T.fire(s, "party:elsewhere.example", "b.example", NOW);
  T.fire(s, "party:earlier.example", "a.example", NOW - 20 * MIN);
  const changes = T.breakage(s, {site: "a.example", now: NOW + MIN});
  assert.deepEqual(changes.map((c) => c.key), ["party:here.example"]);
  // Explicit keys (a reload names what fired on the page it reloads).
  assert.deepEqual(T.breakage(s, {site: "c.example", keys: ["party:elsewhere.example", "party:missing"], now: NOW}).map((c) => c.key), ["party:elsewhere.example"]);
  // A second signal more than a week later lifts that site too but does not demote.
  T.fire(s, "party:here.example", "d.example", NOW + 9 * DAY);
  assert.deepEqual(T.breakage(s, {site: "d.example", now: NOW + 9 * DAY}).map((c) => c.action), ["site"]);
  assert.deepEqual(T.breakage(s, {site: null, now: NOW}), []);
});

test("undo drops a decision for good; shadow decisions that stop firing are forgotten; state is validated", () => {
  const s = T.createState();
  T.propose(s, {kind: "cookie", subject: "_xid", now: NOW});
  T.fire(s, "cookie:_xid", "a.example", NOW);
  assert.equal(T.undo(s, "cookie:_xid", NOW + MIN), true);
  assert.equal(T.isUndone(s, "cookie:_xid"), true);
  assert.equal(T.counts(s).undone, 1, "an allowed decision is not counted as stopped by breakage");
  assert.equal(T.fire(s, "cookie:_xid", "a.example", NOW + 2 * MIN), null, "an undone decision never fires");
  assert.equal(T.undo(s, "cookie:missing"), false);
  T.propose(s, {kind: "url", subject: "t.example/p", max: "T2", now: NOW});
  assert.equal(T.prune(s, NOW + 91 * DAY), 1, "the shadow URL decision that never fired is forgotten");
  assert.ok(T.get(s, "cookie:_xid"), "an undo is kept");
  const broken = {schema: 1, decisions: {ok: {kind: "party", subject: "x", tier: "T1", max: "T2", since: NOW, fired: {}, hits: {}, broke: [], off: []},
    bad: {kind: "party", tier: "T9", max: "T2", since: NOW}, worse: null}};
  assert.deepEqual(Object.keys(T.validState(broken).decisions), ["ok"]);
  assert.deepEqual(T.validState({schema: 2}), T.createState());
});

test("age moves every timestamp back, so a tick can see a week go by", () => {
  const s = T.createState();
  T.propose(s, {kind: "url", subject: "t.example/p", max: "T2", now: NOW});
  T.fire(s, "url:t.example/p", "a.example", NOW + MIN);
  T.age(s, 8 * DAY);
  assert.deepEqual(T.tick(s, NOW + 2 * MIN).map((c) => c.to), ["T1"]);
});
