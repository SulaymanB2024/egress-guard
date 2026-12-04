import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import {LAB_PROBES, LAB_PROBE} from "../collector/probes.mjs";
import {REGISTRY, CONTEXTS} from "../../tests/browser/fingerprint/registry.mjs";

test("lab probes meet the registry contract and are registered once", () => {
  assert.equal(new Set(LAB_PROBES.map((p) => p.id)).size, LAB_PROBES.length);
  for (const probe of LAB_PROBES) {
    assert.match(probe.id, /^lab-[a-z0-9-]+$/);
    assert.equal(probe.permission, "none");
    assert.ok(probe.timeout_ms > 0 && probe.timeout_ms <= 1500);
    assert.ok(probe.contexts.length && probe.contexts.every((c) => CONTEXTS.includes(c)));
    assert.match(probe.source, /^https:\/\//);
    assert.equal(LAB_PROBE[probe.id], probe);
    assert.equal(REGISTRY.filter((row) => row.id === probe.id).length, 1);
  }
});

test("each probe runs from its own source text in a bare realm: it reports unsupported or measures, never a missing name", async () => {
  for (const probe of LAB_PROBES) {
    const realm = vm.createContext({performance, setTimeout, clearTimeout});
    const run = vm.runInContext(`(${probe.run.toString()})`, realm);
    let outcome;
    try {
      const result = await run({unsupported(reason) { throw Object.assign(new Error(reason), {code: "UNSUPPORTED"}); }});
      outcome = result.positive === true ? "measured" : "control-failed";
    } catch (error) {
      assert.equal(error.code, "UNSUPPORTED", `${probe.id} threw ${error.message}`);
      outcome = "unsupported";
    }
    // Only the engine probe needs nothing beyond ECMAScript and a clock.
    assert.equal(outcome, probe.id === "lab-engine-quirks" ? "measured" : "unsupported", probe.id);
  }
});
