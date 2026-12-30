const test = require("node:test");
const assert = require("node:assert/strict");
const loading = import("../../macos/chrome-policy/chrome-jit-cost.mjs");

test("paired JIT cost keeps each navigation pair together in resampling", async () => {
  const {pairedSummary} = await loading;
  const pairs = [6, 12, 8, 40, 10, 14, 100, 4].map(x => [x, x + 2]);
  const result = pairedSummary(pairs);
  assert.deepEqual(result.ci95Ms, [2, 2]);
  assert.equal(result.differenceMs, 2);
  assert.equal(result.medianPairDeltaMs, 2);
  assert.equal(result.pairs, 8);
  assert.deepEqual(result, pairedSummary(pairs));
});

test("missing or failed measurements never shrink the JIT cost denominator", async () => {
  const {pairedSummary} = await loading;
  for (const missing of [null, NaN, 0, Infinity]) {
    const pairs = Array.from({length: 8}, () => [5, 6]);
    pairs[3][1] = missing;
    assert.throws(() => pairedSummary(pairs), /timing/);
  }
  assert.throws(() => pairedSummary([[5, 6]]), /six/);
});
