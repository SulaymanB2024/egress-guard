"use strict";
// The two DNR owners must never race or let a stale allow survive an unknown list generation.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const crypto = require("node:crypto");
const dnr = require("../../browser/core/dnr.js");
const hosts = require("../../browser/core/hosts.js");
const {partition, BASE} = require("../../scripts/lib/dynamic-bank.cjs");
const api = require("../../browser/worker/dynamic-bank.js");
const clone = x => JSON.parse(JSON.stringify(x));
const OWN = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/";
const src = p => fs.readFileSync(path.join(__dirname, "../../browser/worker", p), "utf8");
const native = (id, type, name, regex = false) => ({id, priority: type === "allow" ? 2 : 1, action: {type},
  condition: {...(regex ? {regexFilter: `/${name}$`} : {urlFilter: `||${name}.test^`}), resourceTypes: ["script"]}});
const packageBank = (name = "ads") => partition({"easylist": [native(1, "block", name), native(2, "block", "count", true)],
  "filter-allow": [native(1, "allow", "permit")]}, {});
const user = (id, suffix = "a") => ({id, kind: "request", action: "block", site: "publisher.example", host: "publisher.example", path: `/${suffix}`,
  types: ["script"], createdAt: 1});

function fake({pkg = packageBank(), initial = [], initialPolicy = [user("a")], quotas = {}} = {}) {
  const state = {pkg, native: clone(initial), policyRules: clone(initialPolicy), local: {}, session: {}, sessionRules: [], calls: [], faults: {}, quotas};
  const fail = (name, value) => { if (typeof state.faults[name] === "function" ? state.faults[name](value) : state.faults[name]) throw new Error(`injected ${name}`); };
  const area = name => ({
    async get(key) { fail(`${name}Read`, key); return {[key]: state[name][key] === undefined ? undefined : clone(state[name][key])}; },
    async set(values) { fail(`${name}Write`, values); Object.assign(state[name], clone(values)); },
    async remove(keys) { fail(`${name}Remove`, keys); for (const key of [].concat(keys)) delete state[name][key]; },
  });
  const D = {
    MAX_NUMBER_OF_DYNAMIC_RULES: 30000, MAX_NUMBER_OF_UNSAFE_DYNAMIC_RULES: 5000, MAX_NUMBER_OF_REGEX_RULES: 1000,
    GUARANTEED_MINIMUM_STATIC_RULES: 30000, ...quotas,
    async getDynamicRules(filter) {
      state.calls.push({read: filter ? [...filter.ruleIds] : "all"}); fail("dynamicRead", filter);
      const read = filter ? state.native.filter(r => filter.ruleIds.includes(r.id)) : state.native;
      return clone(read);
    },
    async updateDynamicRules({removeRuleIds = [], addRules = []}) {
      state.calls.push({update: {removeRuleIds: [...removeRuleIds], addRules: clone(addRules)}}); fail("dynamicWrite", {removeRuleIds, addRules});
      const rules = state.faults.partial ? addRules.filter(r => r.id !== BASE + 1) : addRules;
      state.native = clone([...state.native.filter(r => !removeRuleIds.includes(r.id)), ...rules]);
    },
    async getAvailableStaticRuleCount() { state.calls.push({staticRead: true}); fail("staticRead"); return 25000; },
    async getSessionRules() { return clone(state.sessionRules); },
    async updateSessionRules({removeRuleIds = [], addRules = []}) { state.sessionRules = clone([...state.sessionRules.filter(r => !removeRuleIds.includes(r.id)), ...addRules]); },
  };
  const C = {runtime: {getManifest: () => ({version: "0.12.2"})}, declarativeNetRequest: D, storage: {local: area("local"), session: area("session")},
    tabs: {query: async () => [{id: 1, url: "https://publisher.example/"}]}, alarms: {create: async () => {}, clear: async () => {}}};
  async function worker({build = `build-${state.pkg.meta.version}`, metadata = state.pkg.meta} = {}) {
    const context = vm.createContext({crypto: crypto.webcrypto, TextEncoder, TextDecoder, URL, URLSearchParams, console,
      fetch: async url => {
        assert.equal(url, OWN + "rules/dynamic-bank.json"); state.calls.push({artifact: true}); fail("artifactRead");
        const body = new TextEncoder().encode(state.faults.corrupt ? "[]" : state.pkg.body);
        return {ok: true, arrayBuffer: async () => body.buffer};
      }});
    for (const f of ["dynamic-bank.js", "policy.js"]) vm.runInContext(src(f), context, {filename: f});
    const store = {rules: clone(state.policyRules), exceptions: [], rejected: [], load: async () => {}, save: async () => {},
      snapshot() { return clone({rules: this.rules, exceptions: this.exceptions}); }};
    const shared = {modes: {defaultMode: "standard", sites: {}, allowHosts: {}, cleanOff: []}, pauses: {}};
    const pol = context.EGWorkerPolicy.create({chrome: C, hosts, dnr, lists: {build, dynamicBank: metadata, coverage: {globalPool: {guaranteedStaticRules: 6000}}}, ownUrl: OWN,
      hardeningApi: null, store, learn: {learnerApi: null, LEARNED_URLS: {}, urlIndex: new Map()}, shared, ALARM: "expiry", CONTINUE_MINUTES: 10,
      CONTINUE_BASE: 100000, PASS_BASE: 200000, EMBED_BASE: 300000, PASS_MS: 10000,
      loadGenericOff: async () => {}, loadModes: async () => {}, saveModes: async () => {}, loadPauses: async () => [], savePauses: async () => {},
      effectiveModes: () => shared.modes, crossesIsolation: () => false, retireNoise: async () => {}, isThreat: async () => false, broadcastSite: async () => {}});
    await pol.ready;
    return {pol, store, shared};
  }
  const calls = key => state.calls.filter(x => key in x).map(x => x[key]);
  const banks = () => state.native.filter(r => api.ownsRuleId(r.id)).sort((a, b) => a.id - b.id);
  const policy = () => state.native.filter(r => !api.ownsRuleId(r.id));
  return {state, D, worker, calls, banks, policy};
}

test("guaranteed bank: first install is atomic with user policy; health and category read back; ordinary sync never rereads or reinstalls lists", async () => {
  const w = fake(), {pol, store} = await w.worker();
  assert.equal(pol.policy.state, "applied", pol.policy.error);
  assert.deepEqual(w.banks(), w.state.pkg.bank);
  assert.equal(w.policy().length, 1);
  assert.equal(w.calls("update").length, 1);
  assert.equal(w.calls("update")[0].addRules.length, 4);
  assert.equal(pol.ownsBankRule(BASE), true);
  assert.equal(pol.bankCategory(BASE), null, "allow hits must not count as blocked ads");
  assert.equal(pol.bankCategory(BASE + 1), "easylist");
  assert.equal(pol.policy.bank.observedRules, 3);
  assert.equal(pol.policy.bank.availableStaticRules, 25000);
  assert.equal(pol.policy.bank.policyRules, 1);
  assert.equal(pol.policy.bank.freeDynamicRules, 29996);
  assert.equal(pol.policy.bank.freeRegexRules, 998);
  assert.equal(w.state.local[api.KEY].version, w.state.pkg.meta.version);
  const readCount = w.calls("read").length;
  await pol.sync(); await pol.sync();
  assert.equal(w.calls("read").length, readCount, "healthy unchanged navigation must not parse large dynamic JSON");
  assert.equal(w.calls("artifact").length, 1);
  assert.equal(w.calls("update").length, 1);
  store.rules.push(user("b", "b")); await pol.sync();
  const change = w.calls("update")[1];
  assert.equal(change.removeRuleIds.some(api.ownsRuleId), false);
  assert.equal(change.addRules.some(r => api.ownsRuleId(r.id)), false);
  assert.deepEqual(w.banks(), w.state.pkg.bank);
  assert.deepEqual(w.calls("read").at(-1), [1, 2]);
  assert.equal(pol.policy.bank.policyRules, 2);
});

test("worker wake checks policy IDs and exact current permissions, browser restart verifies the whole bank but neither reinstalls", async () => {
  const w = fake(); await w.worker();
  let reads = w.calls("read").length, artifacts = w.calls("artifact").length;
  const wake = await w.worker();
  assert.equal(wake.pol.policy.state, "applied", wake.pol.policy.error);
  assert.deepEqual(w.calls("read").slice(reads), [[1, BASE]]);
  assert.equal(w.calls("artifact").length, artifacts);
  assert.equal(w.calls("update").length, 1);
  w.state.session = {}; reads = w.calls("read").length;
  const restart = await w.worker();
  assert.equal(restart.pol.policy.state, "applied", restart.pol.policy.error);
  assert.deepEqual(w.calls("read").slice(reads), ["all"]);
  assert.equal(w.calls("artifact").length, artifacts + 1);
  assert.equal(w.calls("update").length, 1);
});

test("worker wake detects an altered same-id list allow and repairs it via an exact full scan", async () => {
  const w = fake(); await w.worker();
  w.state.native.find(r => r.id === BASE).condition.urlFilter = "||wrong.test^";
  const wake = await w.worker();
  assert.equal(wake.pol.policy.state, "applied", wake.pol.policy.error);
  assert.deepEqual(w.banks(), w.state.pkg.bank);
  assert.equal(w.calls("update").length, 2);
});

test("new bundle replaces old list generation without destroying policy and removes unknown previous dynamic IDs", async () => {
  const w = fake(); await w.worker();
  w.state.native.push(native(999, "allow", "old-policy"));
  w.state.pkg = packageBank("updated");
  const next = await w.worker();
  assert.equal(next.pol.policy.state, "applied", next.pol.policy.error);
  assert.deepEqual(w.banks(), w.state.pkg.bank);
  assert.equal(w.policy().length, 1);
  const update = w.calls("update").at(-1);
  assert.ok(update.removeRuleIds.includes(999));
  assert.deepEqual(update.removeRuleIds.filter(api.ownsRuleId).sort((a, b) => a-b), [BASE, BASE+1, BASE+2]);
  assert.equal(update.addRules.filter(r => api.ownsRuleId(r.id)).length, 3);
});

test("failed incomplete bank readback is degraded, revokes unverified allows and leaves blocks; retry repairs", async () => {
  const w = fake(); w.state.faults.partial = true;
  const {pol} = await w.worker();
  assert.equal(pol.policy.state, "degraded");
  assert.match(pol.policy.error, /did not confirm.*bank/);
  assert.equal(pol.policy.bank.state, "degraded");
  assert.equal(w.banks().length, 1);
  assert.ok(w.banks().every(r => r.action.type === "block"));
  assert.equal(w.state.session[api.KEY], undefined);
  w.state.faults.partial = false;
  await pol.sync();
  assert.equal(pol.policy.state, "applied", pol.policy.error);
  assert.deepEqual(w.banks(), w.state.pkg.bank);
});

test("storage failure on startup revokes unknown list and user allows only, retains previous list blocks", async () => {
  const pkg = packageBank(), w = fake({pkg, initial: [...pkg.bank, native(12, "allow", "unknown"), native(13, "block", "keep")]});
  w.state.faults.localRead = true;
  const {pol} = await w.worker();
  assert.equal(pol.policy.state, "degraded");
  assert.ok(w.banks().length === 2 && w.banks().every(r => r.action.type === "block"));
  assert.equal(w.policy().length, 1);
  assert.equal(w.policy()[0].id, 13);
  w.state.faults.localRead = false;
  await pol.sync();
  assert.equal(pol.policy.state, "applied", pol.policy.error);
  assert.deepEqual(w.banks(), pkg.bank);
});

test("bank identity check fails closed when unpacked files changed before extension reload", async () => {
  const pkg = packageBank(), w = fake({pkg, initial: pkg.bank});
  w.state.faults.corrupt = true;
  const {pol} = await w.worker();
  assert.equal(pol.policy.state, "degraded");
  assert.match(pol.policy.error, /version does not match/);
  assert.equal(w.banks().length, 2);
  assert.ok(w.banks().every(r => r.action.type === "block"));
});

test("headroom and regex quotas are checked against bank plus policy before native change", async () => {
  const w = fake({quotas: {MAX_NUMBER_OF_DYNAMIC_RULES: api.HEADROOM + 4}}), {pol, store} = await w.worker();
  assert.equal(pol.policy.state, "applied", pol.policy.error);
  assert.equal(pol.policy.bank.freeDynamicRules, api.HEADROOM);
  store.rules.push(user("b", "b"));
  await assert.rejects(pol.sync(), /headroom/);
  assert.equal(w.calls("update").length, 1);
  assert.deepEqual(w.banks(), w.state.pkg.bank);
  const r = fake({quotas: {MAX_NUMBER_OF_REGEX_RULES: 1}});
  const first = await r.worker();
  assert.equal(first.pol.policy.state, "degraded");
  assert.match(first.pol.policy.error, /regular-expression rule capacity/);
  assert.equal(r.calls("update").length, 0);
});
