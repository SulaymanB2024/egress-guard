"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const T = require("../../browser/core/telemetry.js");
const source = fs.readFileSync(require.resolve("../../browser/worker/learning.js"), "utf8");

function setup({permission = true, native = async (_host, message) => message.command === "capabilities"
  ? {schema: 1, ok: true, product: "egress-guard", transport: "native", learning: true} : {schema: 1, ok: true}, saved = {}, learnerState = null} = {}) {
  const calls = [], persisted = [];
  const C = {runtime: {sendNativeMessage: async (host, message) => { calls.push({host, message}); return native(host, message); }},
    permissions: {contains: async () => permission}, storage: {local: {get: async () => ({})}, session: {get: async () => saved, set: async value => persisted.push(value)}}};
  const scope = vm.createContext({EGTelemetry: T, EGLearner: learnerState ? {
    validState: () => learnerState, createState: () => learnerState, prune: () => {}, learned: () => []} : null, setTimeout, clearTimeout, URL, Date,
    fetch: () => { throw new Error("learning must never contact a proxy"); }});
  vm.runInContext(source, scope);
  const learning = scope.EGWorkerLearning.create({chrome: C, hosts: {}, sync: async () => {}});
  return {learning, calls, persisted};
}
function observe(learning) { T.request(learning.agg, {site: "site.example", party: "tracker.example", type: "image", path: "/reset/secret-value"}); }

test("a missing permission or host drops aggregates without network requests or prompts", async () => {
  for (const options of [{permission: false}, {native: async () => { throw new Error("not registered"); }}]) {
    const {learning, calls} = setup(options); observe(learning);
    assert.equal((await learning.flushTelemetry()).sent, 0);
    assert.equal(T.empty(learning.agg), true);
    assert.equal(calls.filter(c => c.message.command === "ingest").length, 0);
  }
});
test("only the separate native host receives normalized aggregate batches", async () => {
  const {learning, calls} = setup(); observe(learning);
  assert.equal((await learning.flushTelemetry()).sent, 1);
  assert.deepEqual(calls.map(c => c.host), ["org.egress_guard.learning", "org.egress_guard.learning"]);
  const row = calls[1].message.batch.observations[0];
  assert.deepEqual(Object.keys(row.features.paths), [T.encodeKey("/{other}/{other}")]);
  assert.equal(JSON.stringify(calls).includes("secret-value"), false);
});
test("a wrong capability response cannot receive browsing aggregates", async () => {
  const {learning, calls} = setup({native: async () => ({guard: "egress-guard", ok: true})}); observe(learning);
  assert.equal((await learning.flushTelemetry()).sent, 0);
  assert.equal(calls.length, 1);
});
test("failed native writes are dropped, not resent", async () => {
  const {learning, calls} = setup({native: async (_h, m) => m.command === "capabilities"
    ? {schema: 1, ok: true, product: "egress-guard", transport: "native", learning: true} : {schema: 1, ok: false}});
  observe(learning);
  assert.equal((await learning.flushTelemetry()).sent, 0);
  assert.equal((await learning.flushTelemetry()).sent, 0);
  assert.equal(calls.filter(c => c.message.command === "ingest").length, 1);
});
test("concurrent flushes share one native transaction", async () => {
  const {learning, calls} = setup(); observe(learning);
  await Promise.all([learning.flushTelemetry(), learning.flushTelemetry()]);
  assert.equal(calls.filter(c => c.message.command === "ingest").length, 1);
});
test("old temporary aggregates cannot reintroduce unredacted paths after worker restart", async () => {
  const {learning, calls} = setup({saved: {learnAggregate: {schema: 1, agg: {day: T.day(Date.now()), rows: [
    {site: "site.example", party: "tracker.example", count: 1, blocked: 0, features: {paths: {":reset:secret-value": 1}}}], feedback: []}}}});
  await learning.flushTelemetry();
  assert.equal(calls.some(c => c.message.command === "ingest"), false);
});

test("turning learning off drops queued sharing, including a change during native discovery", async () => {
  for (const alreadyOff of [true, false]) {
    const learnerState = {off: alreadyOff};
    const {learning, calls} = setup({learnerState, native: async () => {
      learnerState.off = true;
      return {schema: 1, ok: true, product: "egress-guard", transport: "native", learning: true};
    }});
    observe(learning);
    assert.equal((await learning.flushTelemetry()).sent, 0);
    assert.equal(calls.filter(c => c.message.command === "ingest").length, 0);
    assert.equal(T.empty(learning.agg), true);
  }
});
