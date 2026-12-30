"use strict";
// Real worker and producer, no profile access, native process, network or real URL.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const T = require("../../browser/core/telemetry.js");
const src = fs.readFileSync(require.resolve("../../browser/worker/learning.js"), "utf8");
const cap = {schema: 1, ok: true, product: "egress-guard", transport: "native", learning: true};
const input = {site: "paper.example", party: "counter.example", path: "/groups/joanne/example.html", type: "image"};

async function worker({native = () => cap, off = false, saved = {}, cookies, sessionGet, sessionSet, localGet, localSet, blockedList, tabs = [], store = false} = {}) {
  const calls = [], state = {off}, local = {}, session = {}, listeners = {}, observations = [];
  const listener = key => ({addListener(fn) { listeners[key] = fn; }});
  const chrome = {
    runtime: {sendNativeMessage: async (_, m) => { calls.push(m); return native(m); }},
    tabs: {query: async () => tabs, onCreated: listener("tab"), onRemoved: listener("closed")},
    cookies, webRequest: {onSendHeaders: listener("request"), onErrorOccurred: listener("block")},
    permissions: {contains: async () => true, onRemoved: listener("removed")},
    storage: {local: {get: localGet || (async () => ({})), set: localSet || (async v => Object.assign(local, structuredClone(v)))},
      session: {get: sessionGet || (async () => saved), set: sessionSet || (async v => Object.assign(session, structuredClone(v)))}}};
  const learner = {validState: () => state, createState: () => state, prune() {}, learned: () => [], cookiesIdentify: () => true,
    queryIdentifiers: () => [], observe(_state, obs) { observations.push(obs); }};
  const scope = vm.createContext({...(store ? {EGLists: {store: true}} : {}), EGTelemetry: T, EGLearner: learner, Date, URL, clearTimeout,
    setTimeout: (fn, ms) => setTimeout(fn, ms).unref()});
  vm.runInContext(src, scope);
  const learn = scope.EGWorkerLearning.create({chrome, hosts: {normalizeHost: h => h, siteOf: h => h}, sync: async () => {}, blockedList});
  await learn.learnerLoaded;
  const add = (party = input.party) => T.request(learn.agg, {...input, party});
  const batches = () => calls.filter(m => m.command === "ingest").map(m => m.batch);
  const parties = () => batches().flatMap(b => Array.from(b.observations, row => row.host));
  return {learn, add, calls, local, session, batches, parties, listeners, observations};
}

test("new observations survive an in-flight failure, but the refused batch never retries", async () => {
  let failed = false;
  const w = await worker({native: m => {
    if (m.command === "ingest" && !failed) {
      failed = true;
      w.add("new.example");
      throw new Error("unavailable");
    }
    return cap;
  }});
  w.add();
  assert.equal((await w.learn.flushTelemetry()).sent, 0);
  assert.equal(w.learn.agg.rows.size, 1);
  assert.equal((await w.learn.flushTelemetry()).sent, 1);
  assert.deepEqual(w.parties(), ["counter.example", "new.example"]);
});

test("off and on before the next flush discards old observations and ignores intervening feedback", async () => {
  const w = await worker();
  w.add();
  await w.learn.setEnabled(false);
  assert.equal(T.empty(w.learn.agg), true);
  assert.equal(w.local.egressGuardLearner.off, true);
  assert.equal(w.session.learnAggregate.agg.rows.length, 0);
  w.learn.breakageSignal("news.example", "pause", {hosts: ["intervening.example"]});
  assert.equal(T.empty(w.learn.agg), true);
  await w.learn.setEnabled(true);
  w.add("later.example");
  await w.learn.flushTelemetry();
  assert.deepEqual(w.parties(), ["later.example"]);
  assert.equal(w.batches()[0].feedback.length, 0);
});

test("off then on during discovery cancels the older transaction without erasing new observations", async () => {
  let first = true;
  const w = await worker({native: async m => {
    if (m.command === "capabilities" && first) {
      first = false;
      await w.learn.setEnabled(false);
      await w.learn.setEnabled(true);
      w.add("new.example");
    }
    return cap;
  }});
  w.add();
  assert.equal((await w.learn.flushTelemetry()).sent, 0);
  assert.equal((await w.learn.flushTelemetry()).sent, 1);
  assert.deepEqual(w.parties(), ["new.example"]);
});

test("off then on between batches never sends the remaining old rows", async () => {
  let first = true;
  const w = await worker({native: async m => {
    if (m.command === "ingest" && first) {
      first = false;
      await w.learn.setEnabled(false);
      await w.learn.setEnabled(true);
    }
    return cap;
  }});
  for (let i = 0; i < 2200; i++) w.add("host-" + i + ".example");
  assert.equal((await w.learn.flushTelemetry()).sent, 1);
  assert.equal(w.parties().length < 2200, true);
  assert.equal((await w.learn.flushTelemetry()).sent, 0);
});

test("a delayed cookie observation cannot cross an off/on boundary", async () => {
  const pending = Promise.withResolvers();
  const w = await worker({cookies: {getAll: () => pending.promise}});
  w.listeners.request({tabId: 3, type: "image", url: "https://counter.example/x", initiator: "https://paper.example/"});
  assert.equal(w.learn.partyCookie.size, 1);
  await w.learn.setEnabled(false);
  assert.equal(w.learn.partyCookie.size, 0);
  await w.learn.setEnabled(true);
  pending.resolve([]);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(w.observations.length, 0);
  assert.equal(T.empty(w.learn.agg), true);
});

test("pre-shape temporary storage is neither sent nor reused after restart", async () => {
  const saved = {learnAggregate: {schema: 2, agg: {day: T.day(Date.now()),
    rows: [{site: input.site, party: input.party, count: 1, blocked: 0, features: {paths: {":groups:joanne": 1}}}],
    feedback: [{host: input.party, site: input.site, detail: "old private detail", signal: "undo"}]}}};
  const w = await worker({saved});
  await w.learn.flushTelemetry();
  assert.equal(w.batches().length, 0);
  assert.doesNotMatch(JSON.stringify(w.session), /joanne|private detail/);
});

test("different local event dates stay separate when a cookie lookup completes after midnight", () => {
  const last = new Date(2026, 11, 1, 23, 59, 59).getTime();
  const agg = T.create(last);
  T.request(agg, {...input, now: last + 2000});
  T.blocked(agg, {...input, now: last});
  const rows = JSON.parse(T.drain(agg)).observations;
  assert.deepEqual(rows.map(o => [o.day, o.count, o.blocked]), [["2026-12-02", 1, 0], ["2026-12-01", 1, 1]]);
});

test("pending resume does not collect or share until the setting is durable", async () => {
  const write = Promise.withResolvers(), started = Promise.withResolvers();
  const w = await worker({off: true, localSet: () => { started.resolve(); return write.promise; }});
  const resume = w.learn.setEnabled(true);
  await started.promise;
  assert.equal(w.learn.learningOn(), false);
  w.learn.breakageSignal("site.example", "pause", {hosts: ["early.example"]});
  write.resolve();
  assert.equal(await resume, true);
  assert.equal(w.learn.learningOn(), true);
  assert.equal(T.empty(w.learn.agg), true);
});

test("saved opt-out survives a failed session clear and cannot resume over stale data", async () => {
  const w = await worker({sessionSet: async () => { throw new Error("quota"); }});
  w.add();
  assert.equal(await w.learn.setEnabled(false), false);
  assert.equal(w.local.egressGuardLearner.off, true);
  assert.equal(w.learn.learningOn(), false);
  assert.equal(await w.learn.setEnabled(true), false);
  assert.equal(w.learn.learningOn(), false);
  assert.equal((await w.learn.flushTelemetry()).sent, 0);
  assert.equal(w.calls.length, 0);
});

test("session restore cannot race with off and on or resurrect a retired batch", async () => {
  const saved = Promise.withResolvers();
  const w = await worker({sessionGet: () => saved.promise});
  await w.learn.setEnabled(false);
  await w.learn.setEnabled(true);
  const agg = T.create();
  T.request(agg, input);
  saved.resolve({learnAggregate: {schema: 3, agg: {day: agg.day, rows: [...agg.rows.values()], feedback: []}}});
  w.add("fresh.example");
  await w.learn.flushTelemetry();
  assert.deepEqual(w.parties(), ["fresh.example"]);
  const reboot = await worker({saved: w.session});
  await reboot.learn.flushTelemetry();
  assert.equal(reboot.batches().length, 0);
});

test("permission loss cancels discovery even if permission returns before its reply", async () => {
  const w = await worker({native: m => {
    if (m.command === "capabilities") w.listeners.removed({permissions: ["nativeMessaging"]});
    return cap;
  }});
  w.add();
  assert.equal(typeof w.listeners.removed, "function");
  w.listeners.removed({permissions: ["cookies"]});
  assert.equal(w.learn.agg.rows.size, 1);
  assert.equal((await w.learn.flushTelemetry()).sent, 0);
  assert.equal(w.parties().length, 0);
  assert.equal(w.learn.learningOn(), true);
});

test("a failed settings read cannot implicitly opt into native sharing or overwrite unread settings", async () => {
  const w = await worker({localGet: async () => { throw new Error("unavailable"); }});
  assert.equal(w.learn.learningOn(), false);
  w.add();
  assert.equal((await w.learn.flushTelemetry()).sent, 0);
  assert.equal(w.calls.length, 0);
  assert.equal(await w.learn.setEnabled(true), false);
  assert.deepEqual(w.local, {});
});

test("a block is filed under the page it happened on, even if the tab moves on before its list is known", async () => {
  let name;
  const w = await worker({blockedList: () => new Promise((resolve) => { name = resolve; })});
  const open = (host) => w.listeners.request({tabId: 1, requestId: host, type: "main_frame", method: "GET", url: `https://${host}/`, requestHeaders: []});
  open("first.example");
  w.listeners.block({tabId: 1, requestId: "b", type: "script", method: "GET", url: "https://tracker.example/a.js", error: "net::ERR_BLOCKED_BY_CLIENT"});
  open("second.example");
  name("trackers");
  await new Promise(setImmediate);
  assert.deepEqual(Array.from(w.learn.recentBlocks("first.example"), (b) => b.host), ["tracker.example"]);
  assert.equal(w.learn.recentBlocks("second.example").length, 0);
});

const visit = (w, tabId, host) => {
  w.listeners.request({tabId, type: "main_frame", url: `https://${host}/`});
  w.listeners.request({tabId, type: "script", url: "https://counter.example/t.js", initiator: `https://${host}`});
};

test("a private window is never learned from, whether it was open before the worker or opened after it", async () => {
  const w = await worker({tabs: [{id: 1, incognito: false}, {id: 2, incognito: true}]});
  w.listeners.tab({id: 3, incognito: true});
  for (const tabId of [2, 3]) visit(w, tabId, "private.example");
  w.listeners.block({tabId: 2, type: "script", error: "net::ERR_BLOCKED_BY_CLIENT", url: "https://counter.example/t.js", initiator: "https://private.example", requestId: "1"});
  await new Promise(setImmediate);
  assert.equal(w.observations.length, 0);
  assert.equal(T.empty(w.learn.agg), true);
  assert.equal(w.learn.recentBlocks("private.example").length, 0);
  visit(w, 1, "news.example");   // the same requests in an ordinary tab are what learning is for
  await new Promise(setImmediate);
  assert.equal(w.observations.length, 1);
  assert.equal(T.empty(w.learn.agg), false);
});

test("the store copy learns nothing until the person turns learning on, and then remembers the choice", async () => {
  const fresh = await worker({store: true});
  assert.equal(fresh.learn.learningOn(), false);
  visit(fresh, 1, "news.example");
  assert.equal(fresh.observations.length, 0);
  assert.equal(await fresh.learn.setEnabled(true), true);
  const again = await worker({store: true, localGet: async () => ({egressGuardLearner: {schema: 1, parties: {}, visits: {}}})});
  assert.equal(again.learn.learningOn(), true);
  assert.equal((await worker()).learn.learningOn(), true);   // a local build keeps its default
});
