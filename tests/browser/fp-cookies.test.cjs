"use strict";
// First-party tracking cookies (CookieGraph-lite): a script-readable first-party cookie whose value leaves in
// third-party requests, under the same name to the same third party on three sites.
const test = require("node:test");
const assert = require("node:assert/strict");
const F = require("../../browser/core/fp-cookies.js");

const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
const VALUE = "xq.1.1733050000000.Kd8Lp3Zr7Wm2";

test("tokens: the value, the id inside dotted values, long identifier pieces; never short or plain values", () => {
  assert.ok(F.tokens(VALUE).includes(VALUE));
  assert.ok(F.tokens("GA9.1.1234567890.1733050000").includes("1234567890.1733050000"), "the client id inside a GA-style value");
  assert.deepEqual(F.tokens("short"), []);
  assert.deepEqual(F.tokens("1733050000"), [], "a timestamp alone is not an identifier");
  assert.deepEqual(F.tokens(null), []);
});

test("a first-party cookie's value seen in a third-party request is matched by name", () => {
  const memory = F.createMemory();
  assert.equal(F.noteCookie(memory, {site: "a.example", name: "_xyzid", value: VALUE}), true);
  assert.equal(F.noteCookie(memory, {site: "a.example", name: "sess", value: VALUE, httpOnly: true}), false, "HttpOnly: no script set it");
  assert.equal(F.noteCookie(memory, {site: "a.example", name: "OptanonConsent", value: VALUE}), false, "a consent record is never touched");
  assert.equal(F.noteCookie(memory, {site: "a.example", name: "_ga", value: VALUE}), false, "already removed by name (core/cookies.js)");
  const values = F.queryValues(`https://t.example/c?fpid=${encodeURIComponent(VALUE)}&v=2`);
  assert.deepEqual(F.matches(memory, "a.example", values), ["_xyzid"]);
  assert.deepEqual(F.matches(memory, "b.example", values), [], "only the site's own cookies");
  assert.deepEqual(F.matches(memory, "a.example", F.queryValues("https://t.example/c?x=1")), []);
});

test("learned when the same name goes to the same third party from three sites; never for its own domain or exempt parties", () => {
  const s = F.createState();
  assert.equal(F.observeFlow(s, {site: "a.example", name: "_xyzid", party: "t.example", now: NOW}), null);
  assert.equal(F.observeFlow(s, {site: "b.example", name: "_xyzid", party: "t.example", now: NOW}), null);
  assert.equal(F.observeFlow(s, {site: "c.example", name: "_xyzid", party: "other.example", now: NOW}), null, "a different recipient");
  assert.equal(F.observeFlow(s, {site: "c.example", name: "_xyzid", party: "t.example", now: NOW}), "_xyzid");
  assert.deepEqual(F.learned(s).map((x) => [x.name, x.party, x.sites.length]), [["_xyzid", "t.example", 3]]);
  assert.equal(F.applies(s, {name: "_xyzid", site: "d.example"}), true);
  assert.equal(F.applies(s, {name: "_xyzid", site: "t.example"}), false, "the tracker's own cookie is the party learner's business");
  assert.equal(F.applies(s, {name: "_xyzid", site: "d.example", httpOnly: true}), false);
  assert.equal(F.applies(s, {name: "other", site: "d.example"}), false);
  for (const party of ["stripe.com", "a.example"]) {
    assert.equal(F.observeFlow(s, {site: "a.example", name: "__pay", party, now: NOW}), null);
  }
  assert.equal(s.names.__pay, undefined, "payments and the site itself are never recipients");
});

test("undo is for good; stale unlearned names expire", () => {
  const s = F.createState();
  for (const site of ["a.example", "b.example", "c.example"]) F.observeFlow(s, {site, name: "_xyzid", party: "t.example", now: NOW});
  assert.equal(F.undo(s, "_xyzid"), true);
  assert.equal(F.applies(s, {name: "_xyzid", site: "d.example"}), false);
  for (const site of ["d.example", "e.example", "f.example"]) assert.equal(F.observeFlow(s, {site, name: "_xyzid", party: "t.example", now: NOW}), null);
  F.observeFlow(s, {site: "a.example", name: "_tmp", party: "t.example", now: NOW});
  assert.equal(F.prune(s, NOW + 31 * 86400000), 1);
  assert.deepEqual(F.validState({schema: 9}), F.createState());
});
