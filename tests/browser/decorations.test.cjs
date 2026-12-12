"use strict";
// Learned link decorations (PURL-lite): identifiers carried across sites in query parameters, compiled to removeParams.
const test = require("node:test");
const assert = require("node:assert/strict");
const D = require("../../browser/core/decorations.js");
const P = require("../../browser/core/params.js");

const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
const UID = "Qx7Lm2Pz9Rk4Tw8Vb3Nc", OTHER = "Hd5Fs8Jk2Lq9Wm4Rt7Yz";
const nav = (s, from, to, query) => D.observeNavigation(s, {from, to, found: D.candidates(new URL(`https://${to}/landing?${query}`)), now: NOW});

test("candidates: identifier-like values under eligible names only", () => {
  const found = D.candidates(`https://shop.example/p?mc_xid=${UID}&q=${UID}&utm_source=newsletter&x=${UID}&page=2&ref=${UID}`);
  assert.deepEqual(found.map((f) => f.name), ["mc_xid"], "search, one-letter and page-state names are not decorations");
  for (const key of ["code", "state", "signature", "X-Amz-Signature"]) {
    assert.deepEqual(D.candidates(`https://shop.example/p?mc_xid=${UID}&${key}=${UID}`), [], "sensitive links must not teach any field");
  }
  for (const key of ["product_id", "fileId", "folder-key", "jobId", "application_uuid", "courseId", "documentID", "order_ref", "access_token_id", "email_hash", "wild*card"]) {
    assert.equal(D.eligibleName(key), false, key);
  }
  assert.deepEqual(D.candidates("https://shop.example/p?mc_xid=short"), []);
  assert.deepEqual(D.candidates("not a url"), []);
  for (const kept of P.KEPT) assert.equal(D.eligibleName(kept), false, `${kept} is kept by the parameter policy`);
  for (const stripped of P.GLOBAL.slice(0, 20)) assert.equal(D.eligibleName(stripped), false, `${stripped} is already stripped`);
});

test("the same value arriving on different destination sites marks a decoration; three sites learn it", () => {
  const s = D.createState();
  assert.deepEqual(nav(s, "mail.example", "shop-a.example", `ck_xid=${UID}`), []);
  assert.deepEqual(nav(s, "mail.example", "shop-b.example", `ck_xid=${UID}`), [], "two destinations share the value: evidence on both");
  assert.deepEqual(nav(s, "mail.example", "shop-c.example", `ck_xid=${UID}`), ["ck_xid"], "the third destination learns it");
  assert.deepEqual(D.learned(s).map((x) => [x.name, x.sites.length, x.why]), [["ck_xid", 3, ["same-value"]]]);
  assert.deepEqual(nav(s, "mail.example", "shop-d.example", `ck_xid=${UID}`), [], "learned once");
});

test("a page's own ids differ per page and site: different values or one site never learn", () => {
  const s = D.createState();
  nav(s, "mail.example", "shop-a.example", `item_ref=${UID}`);
  nav(s, "mail.example", "shop-b.example", `item_ref=${OTHER}`);
  nav(s, "mail.example", "shop-c.example", `item_ref=Zz9Yy8Xx7Ww6Vv5Uu4Tt`);
  assert.deepEqual(D.learned(s), []);
  for (let i = 0; i < 5; i++) nav(s, null, "shop-a.example", `item_ref=${UID}`);
  assert.deepEqual(D.learned(s), [], "the same value on one site is page state");
  // Same-site and same-company navigations carry page state.
  nav(s, "www.example", "www.example", `ck_xid=${UID}`);
  nav(s, "google.com", "youtube.com", `ck_xid=${UID}`);
  assert.deepEqual(Object.keys(s.names), ["item_ref"]);
});

test("a value that arrived in the address and then went to a third party is a decoration", () => {
  const s = D.createState();
  assert.equal(D.observeFlow(s, {site: "a.example", name: "vero_xid", now: NOW}), null);
  assert.equal(D.observeFlow(s, {site: "b.example", name: "vero_xid", now: NOW}), null);
  assert.equal(D.observeFlow(s, {site: "c.example", name: "vero_xid", now: NOW}), "vero_xid");
  assert.deepEqual(D.learned(s)[0].why, ["flows"]);
  assert.equal(D.observeFlow(s, {site: "d.example", name: "code", now: NOW}), null, "a functional name is never learned");
});

test("sign-in and payment destinations are never learned from; undo is for good", () => {
  const s = D.createState();
  for (const to of ["stripe.com", "okta.com", "paypal.com"]) nav(s, "shop.example", to, `ck_xid=${UID}`);
  assert.deepEqual(D.learned(s), []);
  for (const to of ["a.example", "b.example", "c.example"]) nav(s, "mail.example", to, `ck_xid=${UID}`);
  assert.equal(D.undo(s, "ck_xid"), true);
  assert.deepEqual(D.learned(s), []);
  for (const to of ["d.example", "e.example", "f.example"]) nav(s, "mail.example", to, `ck_xid=${UID}`);
  assert.deepEqual(D.learned(s), [], "never learned again");
  assert.equal(D.undo(s, "missing"), false);
});

test("compiled like the parameter policy: urlFilter per name, merged with the global names, no regex, lifted sites excluded", () => {
  const rules = D.compile([{subject: "ck_xid", off: []}, {subject: "vero_xid", off: ["shop.example"]}, {subject: "code", off: []}],
    {firstId: 810000, priority: 9, globalNames: ["utm_source", "fbclid"], excludedHosts: ["mail.example"]});
  assert.equal(rules.length, 4, "two rules per learned name; functional names are dropped");
  assert.deepEqual(rules.map((r) => r.id), [810000, 810001, 810002, 810003]);
  for (const r of rules) {
    assert.equal(r.priority, 9);
    assert.equal(r.condition.regexFilter, undefined);
    assert.deepEqual(r.condition.resourceTypes, ["main_frame"]);
    assert.deepEqual(r.condition.requestMethods, ["get"]);
    assert.equal(r.condition.isUrlFilterCaseSensitive, true);
  }
  assert.deepEqual(rules.map((r) => r.condition.urlFilter), ["?ck_xid=", "&ck_xid=", "?vero_xid=", "&vero_xid="]);
  assert.deepEqual(rules[0].action.redirect.transform.queryTransform.removeParams, ["utm_source", "fbclid", "ck_xid"]);
  assert.deepEqual(rules[2].action.redirect.transform.queryTransform.removeParams, ["utm_source", "fbclid", "ck_xid", "vero_xid"]);
  assert.deepEqual(rules[0].condition.excludedRequestDomains, ["mail.example"]);
  assert.deepEqual(rules[2].condition.excludedRequestDomains, ["mail.example", "shop.example"], "a decoration lifted on a site keeps it there");
  assert.equal(rules[0].action.redirect.transform.queryTransform.removeParams.includes("vero_xid"), false,
    "a name lifted somewhere is removed only by its own rules");
  assert.deepEqual(D.compile([], {firstId: 1, priority: 9}), []);
  assert.throws(() => D.compile([], {firstId: "x", priority: 9}));
  // The defaults merge with the real parameter policy and never remove a protected name.
  const real = D.compile([{subject: "ck_xid", off: []}], {firstId: 1, priority: 9});
  const names = real[0].action.redirect.transform.queryTransform.removeParams;
  assert.ok(names.includes("fbclid") && names.includes("ck_xid"));
  for (const kept of P.KEPT) assert.equal(names.includes(kept), false, kept);
});
