"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const C = require("../../browser/core/collector-learning.js");
const D = require("../../browser/core/decorations.js");
const T = require("../../browser/core/tiers.js");
const L = require("../../browser/core/learner.js");
const H = require("../../browser/core/hosts.js");
const ID = "555bc373-e114-4551-a4c2-0dbc88c95267", ID2 = "c14d00c1-734b-4995-9ba0-c09cb4d66e87";
const EPOCH = Date.UTC(2026, 11, 5);
const detail = (site, extra = {}) => ({initiator: `https://${site}`, frameId: 0, documentId: "doc", method: "GET", type: "image", documentLifecycle: "active", ...extra});
const receiver = (path) => new URL(`https://collector.example${path}`);
const fields = (src) => C.queryFields(receiver(src));

test("only a reporting-shaped request by the actual top-frame document can qualify", () => {
  const site = "news.example", d = detail(site), r = receiver("/v2/collect?visitor_id=" + ID);
  assert.ok(C.routeFor(d, r, site));
  for (const path of ["/checkout/collect", "/account/metrics", "/f1a3d473-918e-437b-9ccc-7e83554b3858/collect", "/avatar", "/cart/track", "/collective", "/%63ollect"]) assert.equal(C.routeFor(d, receiver(path), site), null, path);
  assert.equal(C.routeFor({...d, frameId: 1}, r, site), null);
  assert.equal(C.routeFor({...d, initiator: "https://different.example"}, r, site), null);
  assert.equal(C.routeFor({...d, type: "script"}, r, site), null);
  assert.equal(C.routeFor({...d, documentLifecycle: "prerender"}, r, site), null);
  assert.equal(C.routeFor({...d, method: "POST", type: "xmlhttprequest"}, new URL(`https://${site}/k7/e`), site), null);
  assert.equal(C.routeFor({...d, method: "POST", type: "ping"}, new URL(`https://${site}/k7/e`), site).opaque, true);
  assert.equal(C.routeFor({...d, method: "POST", type: "ping"}, new URL(`https://${site}/login`), site), null);
  assert.equal(C.routeFor(d, new URL("https://stripe.com/collect"), site), null);
});

test("query and supported small body fields need an identifier and preserve functional keys and ambiguous fields", () => {
  assert.deepEqual(fields(`/collect?visitor_id=${ID}&state=${ID}&session=${ID}&cart=${ID}&privacy=${ID}`), [{name: "visitor_id", value: ID}]);
  assert.deepEqual(fields(`/collect?visitor_id=${ID}&visitor_id=${ID2}`), []);
  assert.deepEqual(fields(`/collect?%76isitor_id=${ID}`), []);
  assert.deepEqual(fields(`/collect?visitor_id=shared`), []);
  const body = (text) => ({raw: [{bytes: new TextEncoder().encode(text).buffer}]});
  assert.deepEqual(C.bodySample(body(`{"visitor_id":"${ID}","csrf":"${ID}","order":"${ID}"}`)), {fields:[{name: "visitor_id", value: ID}],exclusive:false});
  assert.deepEqual(C.bodySample({formData: {visitor_id: [ID]}}), {fields:[{name: "visitor_id", value: ID}],exclusive:true});
  assert.deepEqual(C.bodySample(body(`visitor_id=${ID}&keep=true`)), {fields:[{name: "visitor_id", value: ID}],exclusive:false});
  assert.deepEqual(C.bodySample(body(`visitor_id=${ID}&visitor_id=${ID2}`)).fields, []);
  assert.deepEqual(C.bodySample(body("x".repeat(5000))).fields, []);
  assert.deepEqual(C.bodySample({raw: [{file: "/private/path"}]}).fields, []);
});

function match(fields, {cookie = "", storage = {}, requireTracking = false, origin = "https://news.example"} = {}) {
  const keys = Object.keys(storage), localStorage = {length: keys.length, key: i => keys[i], getItem: key => storage[key]};
  const ctx = {document: {cookie}, location: {origin: "https://news.example"}, localStorage, fields, origin, requireTracking};
  return JSON.parse(JSON.stringify(vm.runInNewContext(`(${C.matchInDocument.toString()})(origin, fields, requireTracking)`, ctx)));
}
test("document correlation returns indexes only, requires exact values, and keeps authentication/consent state out", () => {
  const f = [{name: "visitor_id", value: ID}, {name: "visitor_id", value: ID2}, {name: "d", value: "1234567890.1700000000"}];
  assert.deepEqual(match(f, {cookie: `session=${ID}; consent=${ID2}`, storage: {access_token: ID, userPassword: ID2}}), []);
  assert.deepEqual(match(f, {storage: {visitor: ID, preference: ID2 + "-longer"}}), [0]);
  assert.deepEqual(match(f, {storage: {preference: ID}, requireTracking: true}), []);
  assert.deepEqual(match(f, {cookie: `visitor=${ID}; _ga=GA1.1.1234567890.1700000000`, requireTracking: true}), [0, 2]);
  assert.deepEqual(match(f, {storage: {uid2: JSON.stringify({advertising_token: ID, refresh_token: ID2})}, requireTracking: true}), [0]);
  assert.deepEqual(match(f, {origin: "https://other.example", storage: {visitor: ID}}), null);
});

test("cross-site correlation creates site-scoped shadow decisions, never inheriting a promoted rule on a new publisher", () => {
  const s = C.createState(), tiers = T.createState(), sites = ["news.example", "shop.example", "sports.example"];
  const url = receiver(`/collect?visitor_id=${ID}`), route = C.routeFor(detail(sites[0]), url, sites[0]);
  let decisions = [];
  for (let i = 0; i < 3; i++) {
    decisions = C.observe(s, {route, name: "visitor_id", site: sites[i], documentId: "doc" + i, now: EPOCH});
    assert.equal(decisions.length, i < 2 ? 0 : 3);
  }
  for (const row of decisions) {
    T.propose(tiers, {...row, now: EPOCH});
    T.fire(tiers, T.keyOf(row.kind, row.subject), row.site, EPOCH);
  }
  const compile = (state = s, extra = {}) => C.compile(state, T.enforced(tiers, "collector"), {firstId: 830000, priority: 1, ...extra});
  assert.deepEqual(compile(), []);
  T.tick(tiers, EPOCH + 8 * T.DAY);
  const rules = compile(C.validState(JSON.parse(JSON.stringify(s))));
  assert.equal(rules.length, 6);
  assert.ok(rules.every((r) => r.condition.topDomains.length === 1 && r.condition.resourceTypes[0] === "image" && r.condition.requestMethods[0] === "get" && r.action.redirect.transform.queryTransform.removeParams[0] === "visitor_id"));
  assert.ok(rules.every((r) => r.condition.urlFilter.startsWith("|https://collector.example/collect?")));
  assert.equal(compile(s, {excludedSites: [sites[0]]}).length, 4);
  assert.equal(compile(s, {ownParty: () => true}).length, 0);
  C.observe(s, {route, name: "visitor_id", site: "fourth.example", documentId: "new", now: EPOCH + 8 * T.DAY});
  assert.equal(compile().length, 6);
  assert.ok(!JSON.stringify(s).includes(ID));
  T.breakage(tiers, {site: sites[0], now: EPOCH + 8 * T.DAY, keys: [T.keyOf(decisions[0].kind, decisions[0].subject)]});
  assert.equal(compile().length, 4);
  C.mixedField(s, route, sites[1], "visitor_id");
  assert.equal(compile().length, 2, "ambiguous use only removes that publisher's decision");
});

test("an opaque same-origin beacon needs three separate documents, and body-only blocking waits two weeks with a mixed-use veto", () => {
  const site = "news.example", url = new URL(`https://${site}/k7/e`);
  const route = C.routeFor(detail(site, {type: "ping", method: "POST"}), url, site);
  const s = C.createState(), tiers = T.createState();
  const add = (documentId) => C.observe(s, {route, site, documentId, now: EPOCH});
  assert.deepEqual(add("first"), []);
  assert.deepEqual(add("first"), []);
  assert.deepEqual(add("second"), []);
  const [row] = add("third");
  T.propose(tiers, {...row, max: "T2", now: EPOCH});
  T.fire(tiers, T.keyOf(row.kind, row.subject), row.site, EPOCH);
  assert.deepEqual(T.tick(tiers, EPOCH + 8 * T.DAY), []);
  assert.deepEqual(T.tick(tiers, EPOCH + 15 * T.DAY), [], "the second shadow week needs a corroborated firing");
  T.fire(tiers, T.keyOf(row.kind, row.subject), row.site, EPOCH + 8 * T.DAY);
  assert.deepEqual(T.tick(tiers, EPOCH + 15 * T.DAY).map(x => x.to), ["T2"]);
  const compile = () => C.compile(s, T.enforced(tiers, row.kind), {firstId: 830000, priority: 1});
  assert.deepEqual(compile().map(x => x.condition.urlFilter), [`|https://${site}/k7/e|`, `|https://${site}/k7/e?`]);
  assert.ok(compile().every(x => x.action.type === "block" && x.condition.resourceTypes[0] === "ping"));
  C.mixedField(s, route, site);
  assert.deepEqual(compile(), []);
});

test("storage-proven decorations qualify across distinct destinations with different identifiers", () => {
  const state = D.createState();
  const found = value => [{name: "ref_uid", value}, {name: "state", value}];
  assert.ok(L.identifies(ID, "ref_uid", "query") && L.identifies(ID2, "ref_uid", "query"));
  for (const [i, to] of ["a.example", "b.example", "c.example"].entries()) {
    assert.deepEqual(D.observeStoredNavigation(state, {from: "source.example", to, found: found(i === 1 ? ID2 : ID), now: EPOCH}), i < 2 ? [] : ["ref_uid"]);
  }
  assert.deepEqual(D.learned(state).map(x => [x.name, x.why]), [["ref_uid", ["stored-id"]]]);
  const rules = D.compile([{subject:"ref_uid",off:[]},{subject:"other_uid",off:[]}], {firstId:1,priority:9,state,globalNames:[],excludedHosts:[]});
  assert.deepEqual(rules[0].condition.initiatorDomains,["source.example"]);
  assert.equal(rules[0].condition.domainType,"thirdParty");
  assert.ok(!rules[2].action.redirect.transform.queryTransform.removeParams.includes("ref_uid"),"other learned rules must not strip it outside its source scope");
  assert.ok(!JSON.stringify(state).includes(ID));
});

test("a native strip that wakes the worker is available for site-local repair", async () => {
  const context = {URL};
  vm.runInNewContext(fs.readFileSync(require.resolve("../../browser/worker/collector-learning.js"), "utf8"), context);
  const site = "news.example", url = receiver(`/collect?visitor_id=${ID}&keep=1`);
  const request = detail(site, {tabId: 7, url: url.href, redirectUrl: receiver("/collect?keep=1").href});
  const route = C.routeFor(request, url, site);
  const subject = C.siteSubject(C.subjectOf(route, "visitor_id"), site), key = T.keyOf("collector", subject);
  let state = null, onRedirect, resolveReady;
  const ready = new Promise((resolve) => { resolveReady = resolve; });
  const interventions = [];
  context.EGWorkerCollectorLearning.create({
    chrome: {webRequest: {onBeforeRedirect: {addListener: (listener) => { onRedirect = listener; }}}},
    api: C, learner: L, tiers: T, hosts: H, getState: () => state, ready,
    isEnabled: () => Boolean(state), topOf: () => site,
    fired: (decision, publisher, _tab, _party, now) => T.fire(state.tiers, decision, publisher, now),
    intervention: (...args) => interventions.push(args),
  });
  onRedirect(request);
  assert.equal(interventions.length, 0);
  state = {collectors: C.createState(), tiers: T.createState()};
  T.propose(state.tiers, {kind: "collector", subject, max: "T1", now: EPOCH});
  T.fire(state.tiers, key, site, EPOCH);
  T.tick(state.tiers, EPOCH + 8 * T.DAY);
  resolveReady();
  await ready;
  assert.equal(interventions.length, 1);
  assert.equal(T.get(state.tiers, key).hits.T1, 1);
  assert.deepEqual(T.breakage(state.tiers, {site}).map((change) => change.key), [key]);
  assert.equal(T.tierOn(T.get(state.tiers, key), site), "T0");
});

function collectorFixture({getStores, getCookies, execute} = {}) {
  const context = {URL, EGParams: require("../../browser/core/params.js")};
  vm.runInNewContext(fs.readFileSync(require.resolve("../../browser/worker/collector-learning.js"), "utf8"), context);
  const state = {decorations: D.createState(), collectors: C.createState(), tiers: T.createState()};
  const events = {reads: 0, saves: 0, probes: 0};
  let enabled = true, before;
  const worker = context.EGWorkerCollectorLearning.create({
    chrome: {
      webRequest: {onBeforeRequest: {addListener(fn) { before ||= fn; }}},
      cookies: {getAllCookieStores: getStores || (async () => [{id: "fixture", tabIds: [7]}]),
        getAll: async () => { events.reads++; return getCookies ? getCookies() : [{name: "ref_uid", value: ID}]; }},
      scripting: {executeScript: async () => { events.probes++; return execute ? execute() : [{documentId: "doc", result: [0]}]; }},
    },
    api: C, learner: L, tiers: T, hosts: H, decorations: D, getState: () => state, getLearner: () => L.createState(),
    isEnabled: () => enabled, topOf: () => "news.example", save() { events.saves++; }, propose() {},
  });
  const reset = () => { enabled = false; worker.discardPending?.(); enabled = true; };
  const navigate = () => worker.navigation(detail("news.example", {tabId: 7}), receiver("/r?ref_uid=" + ID), "collector.example", EPOCH);
  return {worker, state, events, before, reset, navigate};
}

test("learning choices invalidate pending store lookup before any new cookie read", async () => {
  const stores = Promise.withResolvers();
  const f = collectorFixture({getStores: () => stores.promise});
  const old = f.navigate();
  f.reset();
  stores.resolve([{id: "fixture", tabIds: [7]}]);
  await old;
  assert.equal(f.events.reads, 0);
  await f.navigate();
  assert.equal(f.events.reads, 1);
  assert.equal(f.events.saves, 1);
});

test("a cookie lookup begun before opting out cannot teach the next learning period", async () => {
  const cookies = Promise.withResolvers(), entered = Promise.withResolvers();
  const f = collectorFixture({getCookies: () => { entered.resolve(); return cookies.promise; }});
  const old = f.navigate();
  await entered.promise;
  f.reset();
  cookies.resolve([{name: "ref_uid", value: ID}]);
  await old;
  assert.deepEqual(Object.keys(f.state.decorations.names), []);
  assert.equal(f.events.saves, 0);
  await f.navigate();
  assert.deepEqual(Object.keys(f.state.decorations.names), ["ref_uid"]);
});

test("late document matches and buffered request bodies expire on a learning change", async () => {
  const probe = Promise.withResolvers();
  const f = collectorFixture({execute: () => probe.promise});
  const url = receiver("/collect?visitor_id=" + ID);
  const send = (d, target) => f.worker.observe(d, target, "news.example", "collector.example", Date.now());
  const request = detail("news.example", {tabId: 7, requestId: "one", url: url.href});
  send(request, url);
  assert.equal(f.events.probes, 1);
  const bodyUrl = receiver("/collect");
  const body = {...request, requestId: "two", type: "ping", method: "POST", url: bodyUrl.href,
    requestBody: {formData: {visitor_id: [ID]}}};
  f.before(body);
  f.reset();
  probe.resolve([{documentId: "doc", result: [0]}]);
  send(body, bodyUrl);
  await new Promise(setImmediate);
  assert.equal(f.events.saves, 0);
  assert.equal(f.events.probes, 1);
  f.before(body);
  send(body, bodyUrl);
  await new Promise(setImmediate);
  assert.equal(f.events.probes, 2);
  assert.equal(f.events.saves, 1);
});
