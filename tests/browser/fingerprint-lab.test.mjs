import test from "node:test";
import assert from "node:assert/strict";
import {assess, sanitize, SURFACES, assessCreep, sanitizeCreep, CREEP_COMPONENTS} from "./support/fingerprint-assessment.mjs";

function arms() {
  const sample = (site, round, protectedArm) => ({site, round, control: true, headerGpc: protectedArm ? "1" : null,
    contexts: Object.fromEntries(["window", "sameFrame", "crossFrame", "worker"].map(context => [context,
      sanitize(Object.fromEntries([...SURFACES.map(surface => [surface, "stable-" + surface]),
        ["gpc", protectedArm && context !== "worker"], ["descriptor", {present: true, foreignReceiverThrows: !protectedArm}]]), "test-secret")]))});
  const data = protectedArm => ({samples: [sample("a", 0, protectedArm), sample("b", 0, protectedArm), sample("a", 1, protectedArm), sample("b", 1, protectedArm)]});
  return {baseline: data(false), protected: data(true)};
}

test("persistent signatures remain exposed; GPC document success does not hide worker/accessor differences", () => {
  const result = assess(arms());
  assert.equal(result.exposures.filter(row => row.status === "EXPOSED").length, SURFACES.length);
  assert.equal(result.checks.find(row => row.name.startsWith("Document")).status, "PASS");
  assert.equal(result.checks.find(row => row.name.startsWith("Worker")).status, "LEAK");
  assert.equal(result.checks.find(row => row.name.startsWith("GPC accessor")).status, "LEAK");
  assert.ok(result.checks.filter(row => row.name.includes("persistence")).every(row => row.status === "LEAK"));
});

test("missing origins, failed controls, missing contexts cannot earn fingerprint credit", () => {
  for (const mutate of [value => value.protected.samples.pop(), value => value.protected.samples[0].control = false,
    value => delete value.protected.samples[0].contexts.worker, value => value.protected.samples.forEach(row => row.site = "a")]) {
    const value = arms(); mutate(value);
    assert.equal(assess(value).checks[0].status, "ERROR");
    assert.deepEqual(assess(value).exposures, []);
  }
});

test("unavailable and varying surfaces do not imply fingerprint resistance", () => {
  const value = arms();
  value.protected.samples.forEach((row, index) => { row.contexts.window.signals.canvas = null; row.contexts.window.signals.audio = String(index).padStart(64, "0"); });
  const result = assess(value);
  assert.equal(result.checks.find(row => row.name.startsWith("canvas:")).status, "NOT_TESTED");
  assert.equal(result.checks.find(row => row.name.startsWith("audio:")).status, "NOT_TESTED");
  assert.equal(result.exposures.find(row => row.surface === "canvas").status, "REDUCED");
  value.baseline.samples[0].contexts.window.signals.canvas = null;
  assert.equal(assess(value).exposures.find(row => row.surface === "canvas").status, "NOT_TESTED");
});

test("signatures are keyed for one run; raw device values and arrays never enter sanitized results", () => {
  const raw = {canvas: [1, 2, 3], webgl: "private GPU model", screen: [1440, 900], gpc: true,
    descriptor: {present: true, foreignReceiverThrows: false, arbitrary: "not retained"}};
  const one = sanitize(raw, "one"), repeat = sanitize(raw, "one"), other = sanitize(raw, "two");
  assert.deepEqual(one, repeat);
  assert.notEqual(one.signals.webgl, other.signals.webgl);
  assert.equal(JSON.stringify(one).includes("private GPU"), false);
  assert.equal(JSON.stringify(one).includes("not retained"), false);
  assert.equal(one.signals.audio, null);
});

test("upstream component completion cannot hide persistent fingerprints or additional prototype lies", () => {
  const raw = {components: Object.fromEntries(CREEP_COMPONENTS.map(key => [key, "a".repeat(64)])), lieCount: 0, lieProperties: []};
  const baseline = sanitizeCreep(raw, "key");
  const protectedArm = sanitizeCreep({...raw, lieCount: 3, lieProperties: ["Navigator.globalPrivacyControl"]}, "key");
  const checks = assessCreep(baseline, protectedArm);
  assert.equal(checks[0].status, "PASS");
  assert.equal(checks[1].status, "LEAK");
  assert.equal(checks[2].status, "LEAK");
  assert.match(checks[2].detail, /Navigator.globalPrivacyControl/);
  assert.equal(assessCreep(baseline, {completed: false})[0].status, "NOT_TESTED");
  assert.equal(assessCreep(baseline, sanitizeCreep({components: {}, lieCount: 0}, "key"))[0].status, "ERROR");
});
