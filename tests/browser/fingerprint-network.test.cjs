const test = require("node:test");
const assert = require("node:assert/strict");
const loading = import("./fingerprint/network-cases.mjs");

test("receiver absence alone, a timeout or a received but unexecuted script never gets privacy credit", async () => {
  const {classifyObservation: classify} = await loading;
  assert.equal(classify({received: true, executed: true, finished: true}), "DELIVERED");
  assert.equal(classify({received: false, executed: false, blocked: true, finished: true}), "BLOCKED");
  assert.equal(classify({received: false, executed: false, blocked: false, finished: true}), "UNKNOWN");
  assert.equal(classify({received: false, executed: false, blocked: true, finished: false}), "UNKNOWN");
  assert.equal(classify({received: true, executed: false, blocked: true, finished: true}), "UNKNOWN");
});

async function fixture({covered = true} = {}) {
  const {CASES, ACTIVE_JOURNEYS} = await loading;
  const rows = (journeys, status) => journeys.flatMap(journey => CASES.map(item => ({journey, id: item.id, status: status(journey, item)})));
  return {chrome: rows(["initial-a", "initial-b", "fresh-a"], () => "DELIVERED"),
    standard: rows([...ACTIVE_JOURNEYS, "paused-a", "other-site-b"], (journey, item) => item.group === "listed" ||
      (covered && item.group === "candidate" && journey !== "paused-a") ? "BLOCKED" : "DELIVERED")};
}

test("qualified marketing-specific block is required on both sites, after resume, and across a fresh profile", async () => {
  const {qualifyNetwork: qualify} = await loading;
  const good = await fixture();
  assert.deepEqual(qualify(good, {requireCovered: true}), {qualified: true, failures: [], gaps: []});
  const uncovered = await fixture({covered: false});
  assert.equal(qualify(uncovered).qualified, true, "audit of a shipping build can identify a genuine gap");
  assert.equal(qualify(uncovered).gaps.length, 20);
  assert.equal(qualify(uncovered, {requireCovered: true}).qualified, false);
  const otherSite = good.standard.find(row => row.journey === "other-site-b" && row.id === "zori-root");
  otherSite.status = "DELIVERED";
  assert.equal(qualify(good, {requireCovered: true}).qualified, false, "pause must not lift protection on a different site");
});

test("missing/unknown rows, broken functional assets and broken repair do not qualify", async () => {
  const {qualifyNetwork: qualify} = await loading;
  for (const change of [
    arms => { delete arms.standard; },
    arms => { arms.standard.pop(); },
    arms => { arms.standard[0].status = "UNKNOWN"; },
    arms => { arms.standard.find(row => row.id === "security-control-script").status = "BLOCKED"; },
    arms => { arms.standard.find(row => row.id === "zori-root" && row.journey === "paused-a").status = "BLOCKED"; },
  ]) {
    const arms = await fixture(); change(arms);
    assert.equal(qualify(arms, {requireCovered: true}).qualified, false);
  }
});
