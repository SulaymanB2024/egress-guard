const test = require("node:test");
const assert = require("node:assert/strict");
const {compile, CATALOG} = require("../../browser/core/fingerprint-collectors.js");
const {PRIORITY} = require("../../browser/core/dnr.js");

const rules = compile({firstId: 1, priority: PRIORITY.hand});
const matches = (url, resourceType) => rules.some(({condition: c}) =>
  c.requestDomains.includes(new URL(url).hostname) && c.resourceTypes.includes(resourceType) && new RegExp(c.regexFilter).test(url));

test("documented marketing fingerprint endpoints are blocked by a narrow, hand-priority native rule", () => {
  for (const suffix of ["script.min.js", "latest/script.min.js", "v1.0.6/script.min.js?cache=b"]) {
    assert.equal(matches(`https://cdn.zorihq.com/${suffix}`, "script"), true);
  }
  assert.equal(matches("https://ingestion.zorihq.com/ingest", "xmlhttprequest"), true);
  assert.equal(matches("http://ingestion.zorihq.com/ingest?fixture=1", "ping"), true);
  for (const rule of rules) {
    assert.deepEqual(rule.action, {type: "block"});
    assert.equal(rule.priority, PRIORITY.hand);
    assert.ok(rule.priority < PRIORITY.relax, "ordinary site pause must override the rule");
  }
  assert.equal(new Set(rules.map(r => r.id)).size, CATALOG.length);
});

test("unrelated scripts, destinations, forms and security/payment resources are not admitted", () => {
  for (const [url, type] of [
    ["https://cdn.zorihq.com/script.min.js", "main_frame"],
    ["https://cdn.zorihq.com/script.min.js.map", "script"],
    ["https://cdn.zorihq.com/account.js", "script"],
    ["https://other.cdn.example/script.min.js", "script"],
    ["https://cdn.zorihq.com.example/script.min.js", "script"],
    ["https://cdn.zorihq.com/other?url=/script.min.js", "script"],
    ["https://ingestion.zorihq.com/ingestion", "xmlhttprequest"],
    ["https://ingestion.zorihq.com/account?next=/ingest", "xmlhttprequest"],
    ["https://checkout.example/ingest", "xmlhttprequest"],
    ["https://auth.example/fingerprintjs.js", "script"],
  ]) assert.equal(matches(url, type), false, `${type} ${url}`);
});

test("compiler is deterministic, allocates only its fixed catalog, and fails invalid allocations", () => {
  assert.deepEqual(compile({firstId: 20, priority: 6}).map(rule => rule.id), [20, 21]);
  const copy = compile({firstId: 1, priority: 6});
  copy[0].condition.resourceTypes.push("main_frame");
  assert.deepEqual(compile({firstId: 1, priority: 6}), rules);
  for (const firstId of [0, -1, 0.5, undefined, 2147483647]) {
    assert.throws(() => compile({firstId, priority: 6}), /allocation/);
  }
  assert.throws(() => compile({firstId: 1, priority: 0}), /allocation/);
});
