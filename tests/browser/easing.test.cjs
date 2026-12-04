"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const E = require("../../browser/worker/easing.js");
const H = require("../../browser/core/hosts.js");

const DAY = 86400000, T0 = Date.UTC(2026, 11, 4);
const c = (host, list = "trackers") => ({host, list});

test("a reload alone never eases; a pause plus a second signal eases that rule on that site only", () => {
  const s = E.createState();
  assert.deepEqual(E.charge(s, "shop.com", [c("cdn.vendor.net")], {now: T0}), []);
  assert.deepEqual(E.charge(s, "shop.com", [c("cdn.vendor.net")], {now: T0 + 60000}), [], "two reloads are not enough");
  const eased = E.charge(s, "shop.com", [c("cdn.vendor.net")], {now: T0 + 120000, firm: true, why: "paused"});
  assert.deepEqual(eased, [{site: "shop.com", host: "cdn.vendor.net", list: "trackers"}]);
  assert.equal(s.eased["shop.com cdn.vendor.net"].until, T0 + 120000 + E.EASE_DAYS * DAY);
  assert.equal(s.evidence["shop.com cdn.vendor.net"], undefined);
  assert.deepEqual(s.log.map((x) => x.action), ["eased"]);
  // Another site keeps blocking it.
  assert.deepEqual(E.charge(s, "news.com", [c("cdn.vendor.net")], {now: T0, firm: true}), []);
});

test("one breakage seen as a reload and then a pause counts once but stays firm", () => {
  const s = E.createState();
  E.charge(s, "a.com", [c("x.net")], {now: T0});
  assert.deepEqual(E.charge(s, "a.com", [c("x.net")], {now: T0 + 10000, firm: true}), []);
  assert.equal(s.evidence["a.com x.net"].at.length, 1);
  assert.equal(s.evidence["a.com x.net"].firm.length, 1);
  assert.equal(E.charge(s, "a.com", [c("x.net")], {now: T0 + 5 * 60000}).length, 1, "the next reload eases it");
});

test("evidence older than EVIDENCE_DAYS no longer counts", () => {
  const s = E.createState();
  E.charge(s, "a.com", [c("x.net")], {now: T0, firm: true});
  assert.deepEqual(E.charge(s, "a.com", [c("x.net")], {now: T0 + (E.EVIDENCE_DAYS + 1) * DAY}), []);
  assert.equal(s.evidence["a.com x.net"].firm.length, 0);
});

test("Block again keeps the rule blocking on that site for good", () => {
  const s = E.createState();
  E.charge(s, "a.com", [c("x.net")], {now: T0, firm: true});
  E.charge(s, "a.com", [c("x.net")], {now: T0 + DAY, firm: true});
  assert.ok(s.eased["a.com x.net"]);
  assert.equal(E.blockAgain(s, "a.com", "x.net", T0 + 2 * DAY), true);
  assert.equal(s.eased["a.com x.net"], undefined);
  for (let i = 0; i < 4; i++) assert.deepEqual(E.charge(s, "a.com", [c("x.net")], {now: T0 + (3 + i) * DAY, firm: true}), []);
  assert.deepEqual(s.log.map((x) => x.action), ["eased", "blocked again"]);
});

test("easings end after EASE_DAYS", () => {
  const s = E.createState();
  E.charge(s, "a.com", [c("x.net")], {now: T0, firm: true});
  E.charge(s, "a.com", [c("x.net")], {now: T0 + DAY});
  assert.equal(E.expire(s, T0 + DAY + E.EASE_DAYS * DAY - 1), false);
  assert.equal(E.expire(s, T0 + DAY + E.EASE_DAYS * DAY), true);
  assert.deepEqual(Object.keys(s.eased), []);
});

test("caps: at most MAX_PER_SITE easings per site and six hosts per signal", () => {
  const s = E.createState();
  const many = Array.from({length: 9}, (_, i) => c(`h${i}.net`));
  E.charge(s, "a.com", many, {now: T0, firm: true});
  assert.equal(Object.keys(s.evidence).length, 6, "a signal charges the six most recent blocks");
  E.charge(s, "a.com", many, {now: T0 + DAY});
  assert.equal(Object.keys(s.eased).length, 5);
});

test("compile: an allow and a cookie strip per easing, on that site's pages only, between lists and the owner's rules", () => {
  const s = E.createState();
  E.charge(s, "a.com", [c("x.net")], {now: T0, firm: true});
  E.charge(s, "a.com", [c("x.net")], {now: T0 + DAY});
  const rules = E.compile(s, {firstId: 700000, now: T0 + 2 * DAY});
  assert.equal(rules.length, 2);
  assert.deepEqual(rules.map((r) => [r.id, r.priority, r.action.type]), [[700000, 19, "allow"], [700001, 20, "modifyHeaders"]]);
  for (const r of rules) {
    assert.deepEqual(r.condition.requestDomains, ["x.net"]);
    assert.deepEqual(r.condition.topDomains, ["a.com"]);
    assert.ok(!r.condition.resourceTypes.includes("main_frame"));
  }
  assert.deepEqual(rules[1].action.requestHeaders, [{header: "cookie", operation: "remove"}]);
  assert.deepEqual(rules[1].action.responseHeaders, [{header: "set-cookie", operation: "remove"}]);
  assert.deepEqual(E.compile(s, {firstId: 700000, now: T0 + 40 * DAY}), []);
  assert.deepEqual(E.compile(s, {firstId: 700000, now: T0 + 2 * DAY, only: (site) => site !== "a.com"}), [], "not on a Strict site");
  assert.throws(() => E.compile(s, {}));
});

test("cleanState drops malformed or stale entries", () => {
  const good = E.createState();
  E.charge(good, "a.com", [c("x.net")], {now: T0, firm: true});
  E.charge(good, "a.com", [c("x.net")], {now: T0 + DAY});
  E.charge(good, "b.com", [c("y.net")], {now: T0});
  const raw = JSON.parse(JSON.stringify(good));
  raw.eased["evil key"] = {site: "a.com", host: "z.net", list: "trackers", at: T0, until: T0 + DAY};
  raw.eased["a.com long.net"] = {site: "a.com", host: "long.net", list: "trackers", at: T0, until: T0 + 400 * DAY};
  raw.evidence["b.com y.net"].at.push("nope");
  const out = E.cleanState(raw, T0 + 2 * DAY);
  assert.deepEqual(Object.keys(out.eased), ["a.com x.net"]);
  assert.deepEqual(out.evidence["b.com y.net"].at, [T0]);
  assert.deepEqual(E.cleanState({schema: 99}).eased, {});
});

function worker({threat = () => false} = {}) {
  const stored = {}, listeners = [], syncs = [];
  const C = {storage: {local: {get: async () => ({}), set: async (v) => Object.assign(stored, v)}},
    webNavigation: {onCommitted: {addListener: (fn) => listeners.push(fn)}}};
  const tabs = new Map([[1, "shop.com"]]);
  let suspect = null;
  const w = E.create({chrome: C, hosts: H, isThreat: async (h) => threat(h), siteOfTab: (t) => tabs.get(t) || null,
    suspectOf: () => suspect, sync: async () => { syncs.push(Date.now()); }});
  return {w, stored, syncs, reload: (hosts) => { suspect = {hosts}; for (const fn of listeners) fn({frameId: 0, transitionType: "reload", tabId: 1, url: "https://shop.com/"}); }};
}

test("worker: only curated, page-breaking, third-party blocks are charged; threats never", async () => {
  const {w, syncs} = worker({threat: (h) => h === "bad.example"});
  const block = (url, type, list) => w.observe({tabId: 1, url, type}, {list});
  block("https://cdn.vendor.net/a.js", "script", "trackers");
  block("https://pixel.vendor.net/p.gif", "image", "trackers");       // an image cannot break a page
  block("https://cdn.shop.com/a.js", "script", "trackers");           // first party
  block("https://mine.example/a.js", "script", "user");               // the owner's own block
  block("https://learned.example/a.js", "script", "learned");         // the learning lane's
  block("https://bad.example/a.js", "script", "trackers");            // a threat host
  block("https://rec.example/a.js", "script", "replay");
  await w.signal("shop.com", "pause");
  await w.signal("shop.com", "relax");
  const state = w.state();
  assert.deepEqual(Object.keys(state.evidence), ["shop.com cdn.vendor.net"]);
  assert.equal(state.evidence["shop.com cdn.vendor.net"].at.length, 1, "a pause and a switch to Relaxed within 30 s are one breakage");
  assert.deepEqual(Object.keys(state.eased), []);
  assert.equal(syncs.length, 0);
});

test("worker: a pause, then a reload just after the same block, eases it and recompiles", async () => {
  const {w, stored, syncs, reload} = worker();
  w.observe({tabId: 1, url: "https://cdn.vendor.net/a.js", type: "script"}, {list: "trackers"});
  assert.deepEqual(await w.signal("shop.com", "pause"), []);
  // The next signal counts again only 30 s or more later: move this one back in time.
  const e = w.state().evidence["shop.com cdn.vendor.net"];
  e.at = [Date.now() - 60000];
  e.firm = [Date.now() - 60000];
  reload(["other.net"]);                      // a reload about another host charges nothing here
  await new Promise((r) => setTimeout(r, 5));
  assert.deepEqual(Object.keys(w.state().eased), []);
  reload(["cdn.vendor.net"]);
  await new Promise((r) => setTimeout(r, 5));
  assert.deepEqual(Object.keys(w.state().eased), ["shop.com cdn.vendor.net"]);
  assert.match(w.state().eased["shop.com cdn.vendor.net"].why, /reloaded just after a block, 2 times/);
  assert.equal(syncs.length, 1);
  assert.ok(stored[E.KEY].eased["shop.com cdn.vendor.net"]);
  assert.deepEqual(w.forSite("shop.com").map((e) => e.host), ["cdn.vendor.net"]);
  assert.deepEqual(w.forSite("other.com"), []);
  await w.again("shop.com", "cdn.vendor.net");
  assert.deepEqual(w.forSite("shop.com"), []);
  assert.equal(syncs.length, 2);
});
