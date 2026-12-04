import test from "node:test";
import assert from "node:assert/strict";
import {median, medianInterval, medianDifference} from "../lib/stats.mjs";
import {costStudy} from "../lib/cost.mjs";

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

test("a cost study alternates arms and stops once every interval is inside the target", async () => {
  const calls = [];
  const arm = (name, base) => { let k = 0; return {load: async (url) => { calls.push(name); k++; return {ms: base + (k % 5), sent: 3, blocked: name === "b" ? 1 : 0}; }}; };
  const study = await costStudy({a: arm("a", 100), b: arm("b", 120)}, {p: "https://x/"}, {min: 10, max: 200, warmup: 0});
  assert.equal(study.converged, true);
  assert.equal(study.rounds, 10, "tight samples converge at the minimum");
  assert.deepEqual(calls.slice(0, 4), ["a", "b", "b", "a"], "order alternates every round");
  assert.equal(study.overhead.b.p.difference, 20);
  assert.equal(study.arms.b.p.blocked, 1);
  const noisy = await costStudy({a: {load: async () => ({ms: Math.random() * 1000, sent: 0, blocked: 0})}}, {p: "u"}, {min: 6, max: 12, warmup: 0});
  assert.equal(noisy.converged, false);
  assert.equal(noisy.rounds, 12);
});
