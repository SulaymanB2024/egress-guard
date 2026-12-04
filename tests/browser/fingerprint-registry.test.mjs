import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import {performance} from "node:perf_hooks";
import {REGISTRY, CONTEXTS, catalog, execute, browserSource} from "./fingerprint/registry.mjs";
import {canonical, redact} from "./fingerprint/redaction.mjs";
import {assessRegistry} from "./fingerprint/assessment.mjs";

const DIGEST = "a".repeat(64);
function lattice(scope = "device") {
  const probe = {id: "probe", version: 1, family: "rendering", contexts: ["top", "dedicated-worker"], scope};
  const observations = [], contextRuns = [];
  for (const arm of ["baseline", "protected"]) for (let profile = 0; profile < 2; profile++) for (const site of ["a", "b"]) for (let round = 0; round < 2; round++) for (const context of probe.contexts) {
    const identity = {arm, profile, site, round, context};
    observations.push({...identity, probe_id: "probe", probe_version: 1, status: "MEASURED", control: "PASS", timing_ms: 2, digest: DIGEST, checks: {positive: "PASS"}});
    contextRuns.push({...identity, status: "COMPLETE"});
  }
  return {observations, catalog: [probe], options: {profiles: 2, rounds: 2, total_ms: 10, contextRuns}};
}
const assess = value => assessRegistry(value.observations, value.catalog, value.options);

test("probe catalog has distinct versioned permissionless contracts and serializes into a fresh realm", () => {
  assert.equal(REGISTRY.length, 29);
  assert.equal(new Set(REGISTRY.map(row => row.id)).size, REGISTRY.length);
  for (const row of catalog()) {
    assert.equal(row.permission, "none"); assert.ok(Number.isInteger(row.version) && row.version >= 1);
    assert.ok(row.timeout_ms > 0 && row.timeout_ms <= 1500);
    assert.ok(row.contexts.every(context => CONTEXTS.includes(context)));
    assert.match(row.source, /^https:\/\//); assert.equal("run" in row, false);
  }
  const realm = vm.createContext({}); vm.runInContext(browserSource(), realm);
  assert.equal(vm.runInContext("typeof __egFingerprintRun", realm), "function");
});

test("probe runner distinguishes unsupported, inapplicable, failed controls, async and synchronous overruns", async () => {
  const make = (id, run, extra = {}) => ({id, version: 1, contexts: ["top"], timeout_ms: 50, run, ...extra});
  const rows = await execute([
    make("good", () => ({positive: true, value: [1], checks: {same: true}})),
    make("unavailable", env => env.unsupported("missing-feature")),
    make("wrong-realm", () => { throw Error("should not run"); }, {contexts: ["worker"]}),
    make("control", () => ({positive: false, value: [], checks: {same: false}})),
    make("async", () => new Promise(resolve => setTimeout(resolve, 20)), {timeout_ms: 2}),
    make("sync", () => { const end = performance.now() + 12; while (performance.now() < end) {} return {positive: true, value: "late"}; }, {timeout_ms: 2}),
    make("after", () => ({positive: true, value: 1})),
  ], "top");
  assert.deepEqual(rows.map(row => row.status), ["MEASURED", "UNSUPPORTED", "NOT_APPLICABLE", "CONTROL_FAILED", "TIMEOUT", "TIMEOUT", "MEASURED"]);
  assert.equal(rows[3].checks.same, "MISMATCH");
  assert.equal(rows[5].value, undefined);
});

test("redaction is per-run keyed, canonical, bounded and cannot be given a forged identity", () => {
  const raw = {status: "MEASURED", control: "PASS", value: {model: "private GPU model", pixels: [1, 2, -0]}, arm: "forged"};
  const identity = {arm: "protected", probe_id: "canvas"};
  const one = redact(raw, "one", identity), again = redact({...raw, value: {pixels: [1, 2, -0], model: "private GPU model"}}, "one", identity);
  assert.equal(one.digest, again.digest); assert.notEqual(one.digest, redact(raw, "two", identity).digest);
  assert.equal(one.arm, "protected"); assert.equal(JSON.stringify(one).includes("private GPU"), false); assert.equal("value" in one, false);
  assert.notEqual(canonical(-0), canonical(0));
  assert.notEqual(canonical(NaN), canonical(null));
  assert.equal(redact({...raw, value: "x".repeat(9000)}, "one", identity).status, "ERROR");
  assert.equal(redact({...raw, value: new Date()}, "one", identity).status, "ERROR");
});

test("complete repeated and fresh-profile measurements have distinct assessments", () => {
  const value = lattice(), result = assess(value);
  assert.equal(result.checks[0].status, "PASS");
  assert.equal(result.lab.probes[0].persistence, "STABLE"); assert.equal(result.lab.probes[0].cross_profile, "STABLE");
  value.observations.filter(row => row.arm === "protected" && row.profile === 1).forEach(row => row.digest = "b".repeat(64));
  const changed = assess(value).lab.probes[0];
  assert.equal(changed.persistence, "STABLE"); assert.equal(changed.cross_profile, "VARIABLE");
  value.observations.find(row => row.arm === "protected").digest = "c".repeat(64);
  assert.equal(assess(value).lab.probes[0].persistence, "VARIABLE");
});

test("missing cells, a missing fresh profile, duplicate cells and failed controls earn no stability", () => {
  for (const mutate of [value => value.observations.pop(),
    value => value.observations = value.observations.filter(row => row.profile !== 1),
    value => value.observations.push({...value.observations[0]}),
    value => value.observations.find(row => row.arm === "protected").control = "FAIL",
    value => { const row = value.observations.find(row => row.arm === "baseline"); row.status = "CONTROL_FAILED"; row.control = "FAIL"; delete row.digest; },
    value => value.options.contextRuns.pop()]) {
    const value = lattice(); mutate(value); const result = assess(value);
    assert.equal(result.checks[0].status, "ERROR");
    if (value.options.contextRuns.length === 32) assert.equal(result.lab.probes[0].persistence, "INCOMPLETE");
  }
});

test("a single failed baseline control invalidates the affected context and whole comparison", () => {
  const value = lattice(), failed = value.observations.find(row => row.arm === "baseline" && row.context === "dedicated-worker");
  failed.status = "CONTROL_FAILED"; failed.control = "FAIL"; delete failed.digest;
  const result = assess(value), probe = result.lab.probes[0];
  assert.equal(probe.lattice_complete, true);
  assert.equal(probe.samples, 31);
  assert.equal(probe.status, "PARTIAL");
  assert.equal(probe.persistence, "INCOMPLETE");
  assert.equal(probe.cross_profile, "INCOMPLETE");
  assert.equal(probe.contexts.find(row => row.context === "top").persistence, "STABLE");
  assert.equal(probe.contexts.find(row => row.context === "dedicated-worker").status, "INCOMPLETE");
  assert.equal(result.lab.summary.stable_cross_site, 0);
  assert.equal(result.lab.summary.stable_across_profiles, 0);
  assert.equal(result.lab.summary.incomplete, 1);
  assert.match(probe.detail, /baseline\/profile0\/a\/round0\/dedicated-worker CONTROL_FAILED/);
  assert.equal(result.checks[0].status, "ERROR");
});

test("uniformly unavailable contexts remain explicit without hiding complete measured contexts", () => {
  const value = lattice(); value.observations.filter(row => row.context === "dedicated-worker").forEach(row => { row.status = "UNSUPPORTED"; delete row.digest; });
  const result = assess(value), probe = result.lab.probes[0];
  assert.equal(result.checks[0].status, "PASS"); assert.equal(probe.persistence, "STABLE");
  assert.deepEqual(probe.contexts_measured, ["top"]);
  assert.equal(probe.contexts[1].status, "UNAVAILABLE");
  value.observations.find(row => row.context === "dedicated-worker").status = "TIMEOUT";
  assert.equal(assess(value).checks[0].status, "ERROR");
});

test("native realm differences are distinct from tested invariant mismatches", () => {
  const value = lattice(); value.observations.filter(row => row.context === "dedicated-worker").forEach(row => row.digest = "b".repeat(64));
  const probe = assess(value).lab.probes[0];
  assert.equal(probe.realm_consistency, "DIFFERS"); assert.equal(probe.lie_behavior, "NO_MISMATCH_OBSERVED");
  value.catalog[0].scope = "realm";
  assert.equal(assess(value).lab.probes[0].realm_consistency, "CONTEXT_DEPENDENT");
  value.observations[0].checks.positive = "MISMATCH";
  assert.equal(assess(value).lab.probes[0].lie_behavior, "INVARIANT_MISMATCH");
});

test("non-executed cells do not dilute execution-cost quantiles", () => {
  const value = lattice();
  for (let index = 0; index < 100; index++) value.observations.push({probe_id: "other", status: "NOT_APPLICABLE", timing_ms: 0});
  assert.equal(assess(value).lab.timing.p50_probe_ms, 2);
});
