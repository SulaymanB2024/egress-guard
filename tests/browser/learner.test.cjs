"use strict";
// Cross-site tracker learning: identifier detection, the three-site rule, actions, exemptions, undo and DNR output.
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../browser/core/learner.js");

const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
const ID = "a8F3kQ29xZ7mP4wL1vR6";

test("identifier-like values: random ids yes; numbers, dates, words, URLs and short values no", () => {
  for (const yes of [ID, "GA1.2.1234567890.1733050000x", "550e8400-e29b-41d4-a716-446655440000", "dGhpcyBpcyBhIHRlc3Q9PQ5x"]) {
    assert.equal(L.identifierLike(yes), true, yes);
  }
  for (const no of ["1733050000000", "2026-12-01T10:00:00Z", "checkout-success", "https://example.com/a", "example.com",
    "short1A", "true", "aaaaaaaaaaaaaaaa", "ABCDEFGHIJKLMNOP", null, 42]) {
    assert.equal(L.identifierLike(no), false, String(no));
  }
});

test("query identifiers skip version, size and page-state names", () => {
  const ids = L.queryIdentifiers(`https://t.tracker.example/p?uid=${ID}&v=Zx81kP0qL2mN7rT4&w=300&page=2`);
  assert.deepEqual(ids, [ID]);
  assert.deepEqual(L.queryIdentifiers("not a url"), []);
});

test("cookie headers count only identifier values under names that are not choices", () => {
  assert.equal(L.cookieIdentifies(`theme=dark; uid=${ID}`), true);
  assert.equal(L.cookieIdentifies(`OptanonConsent=${ID}; euconsent-v2=${ID}`), false);
  assert.equal(L.cookieIdentifies("lang=en; seen=1"), false);
  assert.equal(L.cookieIdentifies(""), false);
});

test("a party is learned on the third site it identifies the user on, and blocked when it serves no page content", () => {
  const s = L.createState();
  const seen = (site) => L.observe(s, {site, party: "newtracker.example", type: "ping", cookie: true, now: NOW});
  assert.equal(seen("news.example"), null);
  assert.equal(seen("news.example"), null, "the same site twice is still one site");
  assert.equal(seen("shop.example"), null);
  assert.equal(seen("blog.example"), "newtracker.example");
  const [entry] = L.learned(s);
  assert.equal(entry.action, "block");
  assert.deepEqual(entry.sites, ["blog.example", "news.example", "shop.example"]);
  assert.deepEqual(entry.why, ["cookie"]);
});

test("the same value sent from two sites is a shared identifier; page content never counts", () => {
  const s = L.createState();
  L.observe(s, {site: "a.example", party: "sync.example", type: "image", ids: [ID], now: NOW});
  assert.equal(L.learned(s).length, 0);
  L.observe(s, {site: "b.example", party: "sync.example", type: "image", ids: [ID], now: NOW});
  assert.equal(L.observe(s, {site: "c.example", party: "sync.example", type: "xmlhttprequest", ids: [ID], now: NOW}), "sync.example");
  assert.deepEqual(L.learned(s)[0].why, ["shared-id"]);

  const cdn = L.createState();
  for (const site of ["a.example", "b.example", "c.example", "d.example"]) {
    L.observe(cdn, {site, party: "widgets.example", type: "script", ids: [ID], now: NOW});
  }
  assert.equal(L.learned(cdn).length, 0, "a build hash on a shared script is not an identifier");
});

test("a party pages depend on is stripped of cookies instead of blocked, and a block softens to strip", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) {
    L.observe(s, {site, party: "cdn-with-cookie.example", type: "script", cookie: true, now: NOW});
  }
  assert.equal(L.learned(s)[0].action, "strip");

  const t = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(t, {site, party: "mixed.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(t)[0].action, "block");
  for (let i = 0; i < 3; i++) L.observe(t, {site: "a.example", party: "mixed.example", type: "stylesheet", now: NOW});
  L.observe(t, {site: "d.example", party: "mixed.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(t)[0].action, "strip");
});

test("same-company, fraud-check, payment, sign-in and consent parties are never learned", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example", "youtube.com"]) {
    for (const party of ["stripe.com", "hcaptcha.com", "cookielaw.org", "okta.com", "px-cloud.net"]) {
      assert.equal(L.observe(s, {site, party, type: "xmlhttprequest", cookie: true, now: NOW}), null, party);
    }
  }
  assert.equal(L.observe(s, {site: "youtube.com", party: "doubleclick.net", type: "ping", cookie: true, now: NOW}), null);
  assert.equal(L.related("youtube.com", "gstatic.com"), true);
  assert.equal(Object.keys(s.parties).length, 0);
});

test("undo keeps a party open for good and drops its evidence", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(s, {site, party: "x-tracker.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(s).length, 1);
  assert.equal(L.undo(s, "x-tracker.example"), true);
  assert.equal(L.learned(s).length, 0);
  for (const site of ["d.example", "e.example", "f.example"]) L.observe(s, {site, party: "x-tracker.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(s).length, 0);
  assert.deepEqual(s.parties["x-tracker.example"].sites, {});
});

test("stale unlearned parties expire; learned ones stay", () => {
  const s = L.createState();
  L.observe(s, {site: "a.example", party: "old.example", type: "ping", cookie: true, now: NOW - 40 * 86400000});
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(s, {site, party: "kept.example", type: "ping", cookie: true, now: NOW - 40 * 86400000});
  assert.equal(L.prune(s, NOW), 1);
  assert.deepEqual(Object.keys(s.parties), ["kept.example"]);
});

test("compiled rules: third-party only, no top-level navigations, company sites excluded, ids and priority as given", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) {
    L.observe(s, {site, party: "pixel.example", type: "ping", cookie: true, now: NOW});
    L.observe(s, {site, party: "linkedin.com", type: "ping", cookie: true, now: NOW});
    L.observe(s, {site, party: "fonts-with-cookie.example", type: "font", cookie: true, now: NOW});
  }
  const rules = L.compile(s, {firstId: 800000, priority: 13});
  assert.equal(rules.length, 3);
  assert.deepEqual(rules.map((r) => r.id), [800000, 800001, 800002]);
  for (const rule of rules) {
    assert.equal(rule.priority, 13);
    assert.equal(rule.condition.domainType, "thirdParty");
    assert.equal(rule.condition.resourceTypes.includes("main_frame"), false);
  }
  const linkedin = rules.find((r) => r.condition.requestDomains.includes("linkedin.com"));
  assert.equal(linkedin.action.type, "block");
  assert.ok(linkedin.condition.excludedInitiatorDomains.includes("microsoft.com"));
  const strip = rules.find((r) => r.action.type === "modifyHeaders");
  assert.deepEqual(strip.condition.requestDomains, ["fonts-with-cookie.example"]);
  assert.deepEqual(strip.action.requestHeaders, [{header: "cookie", operation: "remove"}]);
  assert.throws(() => L.compile(s, {}));
});

test("state validation and bounds", () => {
  assert.deepEqual(L.validState(null), L.createState());
  assert.deepEqual(L.validState({schema: 9}), L.createState());
  const s = L.createState();
  for (let i = 0; i < 1600; i++) L.observe(s, {site: "a.example", party: `p${i}.example`, type: "ping", cookie: true, now: NOW + i});
  assert.ok(Object.keys(s.parties).length <= 1500);
});
