import test from "node:test";
import assert from "node:assert/strict";
import {median, medianInterval, medianDifference, pairedHodgesLehmann} from "../lib/stats.mjs";
import {assessInterval, assertQuietWindow, costInventory, costStudy, TIME_BUDGET} from "../lib/cost.mjs";
import {saveStudy, latestStudy} from "../lib/results.mjs";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

test("the median's interval comes from order statistics and narrows as samples grow", () => {
  assert.equal(median([3, 1, 2, 10]), 2.5);
  const values = Array.from({length: 100}, (_, i) => i + 1);
  const i = medianInterval(values);
  assert.deepEqual([i.n, i.median, i.low, i.high], [100, 50.5, 40, 61], "ranks 40 and 61 for n = 100 by the normal approximation");
  assert.ok(medianInterval(Array.from({length: 400}, (_, k) => 100 + (k % 10))).relative < 0.05);
  assert.equal(medianInterval([1, 2, 3]).low, null, "too few samples for an interval");
});

test("the difference of medians is reproducible and its interval covers the true shift", () => {
  const a = Array.from({length: 200}, (_, k) => 30 + ((k * 7) % 11)), b = a.map((v) => v + 12);
  const d = medianDifference(a, b);
  assert.equal(d.difference, 12);
  assert.ok(d.low <= 12 && d.high >= 12);
  assert.deepEqual(medianDifference(a, b), d, "same seed, same answer");
});

test("paired Hodges–Lehmann uses Walsh averages of matched differences and exact signed-rank bounds", () => {
  const a = [100, 1, 200, 2, 300, 3];
  const d = pairedHodgesLehmann(a, a.map((v, i) => v + i + 1));
  assert.deepEqual(d, {n: 6, difference: 3.5, low: 1, high: 6});
  assert.deepEqual(pairedHodgesLehmann(a, a.map((v) => v + 2)), {n: 6, difference: 2, low: 2, high: 2});
  assert.equal(pairedHodgesLehmann(a, [1, 2, null, 4, 5, 6]).high, null);
  assert.equal(pairedHodgesLehmann(a, [1, 2, 3]).high, null);
});

test("the cost limit uses unrounded upper and width bounds and rejects broad intervals containing zero", () => {
  const pass = (low, high) => assessInterval({difference: (low + high) / 2, low, high}, TIME_BUDGET).passed;
  assert.equal(pass(-2, 3), true);
  assert.equal(pass(-1, 3.001), false);
  assert.equal(pass(-2.001, 3), false);
  assert.equal(pass(-20, 20), false);
  assert.equal(assessInterval({difference: 0, low: null, high: null}, TIME_BUDGET).passed, false);
});

const quiet = () => {};
test("a cost study alternates paired arms and rejects a precise slowdown", async () => {
  const calls = [];
  const arm = (name, base) => { let k = 0; return {load: async (url) => { calls.push(name); k++; return {ms: base + (k % 5), sent: 3, blocked: name === "b" ? 1 : 0}; }}; };
  const study = await costStudy({a: arm("a", 100), b: arm("b", 120)}, {p: "https://x/"}, {min: 10, max: 20, warmup: 0, checkQuiet: quiet});
  assert.equal(study.converged, true);
  assert.equal(study.rounds, 10, "tight samples converge at the minimum");
  assert.equal(study.gate.passed, false);
  assert.deepEqual(calls.slice(0, 4), ["a", "b", "b", "a"], "order alternates every round");
  assert.equal(study.overhead.b.p.difference, 20);
  assert.equal(study.arms.b.p.blocked, 1);
  let i = 0;
  const noisy = await costStudy({a: arm("a", 100), b: {load: async () => ({ms: ++i % 2 ? 10 : 200, sent: 0, blocked: 0})}}, {p: "u"}, {min: 6, max: 12, warmup: 0, checkQuiet: quiet});
  assert.equal(noisy.converged, false);
  assert.equal(noisy.rounds, 12);
  assert.equal(noisy.gate.passed, false);
});

test("wall-clock check refuses high load before sampling and invalidates a window that becomes loaded", async () => {
  assert.deepEqual(assertQuietWindow(4, 8), {load: 4, limit: 4});
  assert.throws(() => assertQuietWindow(4.01, 8), /Wall-clock cost study requires/);
  let loads = 0, checks = 0;
  const arm = {load: async () => (++loads, {ms: 10, sent: 1, blocked: 0})};
  await assert.rejects(costStudy({a: arm, b: arm}, {p: "u"}, {min: 6, max: 6, warmup: 0, checkQuiet: () => assertQuietWindow(5, 8)}), /Wall-clock cost study requires/);
  assert.equal(loads, 0);
  await assert.rejects(costStudy({a: arm, b: arm}, {p: "u"}, {min: 6, max: 6, warmup: 0, checkQuiet: () => assertQuietWindow(++checks > 4 ? 5 : 4, 8)}), /Wall-clock cost study requires/);
  assert.ok(loads > 0 && loads < 12);
});

test("work gate uses both pages, CPU and heap bounds, and rule/payload growth independently of diagnostic elapsed time", async () => {
  const inventory = {packagedRules: 1000, activeRules: 1000, packagedRegexRules: 100, activeRegexRules: 100, contentScriptBytes: 10000};
  const arm = ({slow = false, extra = {}, heap = 1000000, incomplete = false} = {}) => ({
    costInventory: async () => ({...inventory, ...extra}),
    costLoad: async (url) => ({ms: 100 + (slow ? 400 : 0), sent: 3, blocked: 1, ok: true,
      metrics: {ScriptDuration: 2, TaskDuration: incomplete ? undefined : 5 + (slow && url === "trackers" ? 8 : 0), RecalcStyleDuration: 0.5, LayoutDuration: 0.5, JSHeapUsedSize: heap}}),
  });
  const options = {mode: "work", min: 10, max: 10, warmup: 0, checkQuiet: () => { throw Error("work must not require quiet"); }};
  const pages = {clean: "clean", trackers: "trackers"};
  const noop = await costStudy({parent: arm(), candidate: arm()}, pages, options);
  assert.equal(noop.gate.passed, true);
  const slow = await costStudy({parent: arm(), candidate: arm({slow: true})}, pages, options);
  assert.equal(slow.gate.comparisons.candidate.clean.TaskDuration.passed, true);
  assert.equal(slow.gate.comparisons.candidate.trackers.TaskDuration.passed, false);
  assert.equal(slow.gate.passed, false);
  const memory = await costStudy({parent: arm(), candidate: arm({heap: 1000000 + 512 * 1024 + 1})}, pages, options);
  assert.equal(memory.gate.comparisons.candidate.clean.JSHeapUsedSize.passed, false);
  assert.equal(memory.gate.passed, false);
  const oversized = await costStudy({parent: arm(), candidate: arm({extra: {packagedRegexRules: 103, contentScriptBytes: 10200}})}, pages, options);
  assert.equal(oversized.gate.structure.candidate.final.packagedRegexRules.passed, false);
  assert.equal(oversized.gate.structure.candidate.final.contentScriptBytes.passed, false);
  assert.equal(oversized.gate.passed, false);
  await assert.rejects(costStudy({parent: arm(), candidate: arm({incomplete: true})}, pages, options), /Incomplete cost measurement/);
});

test("paired gate results do not overwrite the card's latest Chrome baseline", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lab-cost-record-"));
  try {
    const baseline = {started: "2026-12-05T15:00:00Z", source: {commit: "baseline"}, study: {pairedBuilds: false}};
    const paired = {...baseline, started: "2026-12-05T16:00:00Z", study: {pairedBuilds: true}};
    assert.ok(saveStudy(baseline, dir).endsWith(".cost.json"));
    assert.ok(saveStudy(paired, dir).endsWith(".cost-gate.json"));
    assert.deepEqual(latestStudy(dir), baseline);
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});

test("cost inventory counts packaged and actually active rules, regexes, and JS/CSS payload", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lab-cost-test-"));
  const write = (name, value) => fs.writeFileSync(path.join(dir, name), value);
  try {
    write("manifest.json", JSON.stringify({declarative_net_request: {rule_resources: [{id: "a", path: "a.json", enabled: true}, {id: "b", path: "b.json", enabled: false}]},
      content_scripts: [{js: ["a.js"], css: ["a.css"]}]}));
    write("a.json", JSON.stringify([{condition: {regexFilter: "x"}}, {condition: {urlFilter: "y"}}]));
    write("b.json", JSON.stringify([{condition: {regexFilter: "z"}}]));
    write("a.js", "1234"); write("a.css", "123"); write("b.js", "12");
    const runtime = {enabledStaticIds: ["a"], dynamic: {rules: 5, regex: 2}, session: {rules: 3, regex: 0}, registeredScripts: [{js: ["b.js"]}, {js: ["b.js", "a.js"]}]};
    const counts = costInventory(dir, runtime);
    assert.deepEqual([counts.packagedRules, counts.packagedRegexRules, counts.activeRules, counts.activeRegexRules, counts.contentScriptBytes], [3, 2, 10, 3, 9]);
    assert.equal(counts.declaredContentScriptBytes, 15, "report repeated declarations without double-counting shared payload assets");
    assert.throws(() => costInventory(dir, {...runtime, enabledStaticIds: []}), /Expected ruleset is inactive/);
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});
