"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const P = require("../../browser/core/protection-state.js");

function browser({granted = true, initial = {}, starts = 1000000, lifetime = 70} = {}) {
  const clock = {now: starts};
  const event = () => ({addListener(fn) { this.fn = fn; }});
  const data = structuredClone(initial), calls = [], changes = [];
  let state = "FULL", unavailable = false, enabled = false;
  const C = {
    runtime: {getManifest: () => ({declarative_net_request: {rule_resources: [{id: P.RULESET}]}}),
      onStartup: event(), sendNativeMessage: async (host, request) => {
        calls.push({host, request});
        if (unavailable) throw new Error("No local host");
        return {schema: 1, ok: true, state, observed_at: clock.now / 1000, expires_at: clock.now / 1000 + lifetime};
      }},
    permissions: {contains: async () => granted, onAdded: event(), onRemoved: event()},
    storage: {session: {get: async key => ({[key]: structuredClone(data[key])}), set: async items => Object.assign(data, structuredClone(items))}},
    alarms: {onAlarm: event(), get: async () => null, create: (name, details) => changes.push([name, details])},
    declarativeNetRequest: {getEnabledRulesets: async () => enabled ? [P.RULESET] : [],
      updateEnabledRulesets: async change => { changes.push(change); enabled = Boolean(change.enableRulesetIds); },
      setExtensionActionOptions: async value => { changes.push(value); }},
    action: {setBadgeBackgroundColor: async value => { changes.push(value); }, setBadgeText: async value => { changes.push(value); }},
  };
  const start = () => P.create(C, {now: () => clock.now});
  return {C, clock, data, calls, changes, start, setState: value => { state = value; },
    fail: value => { unavailable = value; }, enabled: () => enabled};
}

test("FULL -> each degraded state -> FULL switches fallback and red badge without global block", async () => {
  const b = browser(), p = b.start();
  assert.equal((await p.ready).state, "FULL");
  assert.equal(b.enabled(), false);
  for (const state of ["DEGRADED_PROXY", "DEGRADED_DNS", "FAIL_OPEN", "PAUSED", "UNKNOWN"]) {
    b.clock.now += 60000;
    b.setState(state);
    const record = await p.poll();
    assert.equal(record.state, state);
    assert.equal(record.emergency, true);
    assert.equal(record.badgeRed, true);
  }
  b.clock.now += 60000;
  b.setState("FULL");
  const record = await p.poll();
  assert.equal(record.state, "FULL");
  assert.equal(record.emergency, false);
  assert.equal(record.badgeRed, false);
  assert.equal(record.incident, null);
  assert.equal(b.changes.filter(x => x.enableRulesetIds).length, 1);
  assert.equal(b.changes.filter(x => x.disableRulesetIds).length, 1);
  assert.ok(b.changes.some(x => x.text === "!"));
  assert.ok(b.changes.some(x => x.text === ""));
});

test("poll throttle survives worker restart, network invalidation immediately withholds FULL", async () => {
  const b = browser(), p = b.start();
  await p.ready;
  b.clock.now += 1000;
  assert.equal((await p.networkChanged()).state, "UNKNOWN");
  assert.equal(b.enabled(), true);
  assert.equal(b.calls.length, 1);
  const restarted = b.start();
  assert.equal((await restarted.ready).state, "UNKNOWN");
  assert.equal(b.calls.length, 1);
  b.clock.now += 59000;
  assert.equal((await restarted.poll()).state, "FULL");
  assert.equal(b.calls.length, 2);
  assert.equal(b.enabled(), false);
});

test("missing native permission, failed read, and expired receipt all report UNKNOWN", async () => {
  const missing = browser({granted: false});
  assert.equal((await missing.start().ready).state, "UNKNOWN");
  assert.equal(missing.calls.length, 0);
  assert.equal(missing.enabled(), true);
  const b = browser(), p = b.start();
  await p.ready;
  b.fail(true);
  b.clock.now += 70001;
  assert.equal((await p.poll()).state, "UNKNOWN");
  assert.equal(b.enabled(), true);
  for (const update of [{expires_at: 1000}, {observed_at: 1001}, {expires_at: 1121}, {state: "BAD"}]) {
    assert.equal(P.receipt({schema: 1, ok: true, state: "FULL", observed_at: 1000, expires_at: 1070, ...update}, 1000000, 0).state, "UNKNOWN");
  }
});


test("expiry before the next minute invalidates cached FULL without an early native poll", async () => {
  const b = browser({lifetime: 30}), p = b.start();
  assert.equal((await p.ready).state, "FULL");
  b.clock.now += 30001;
  assert.equal((await p.poll()).state, "UNKNOWN");
  assert.equal(b.calls.length, 1);
  assert.equal(b.enabled(), true);
});
