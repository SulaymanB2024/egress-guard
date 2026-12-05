import test from "node:test";
import assert from "node:assert/strict";
import {findingRows, costSection} from "../lib/report.mjs";

const findings = [{title: "t", study: "clean", cardLabel: "added:", above: 6, why: "w", fix: "f", owner: "o"}];
const card = {standard: {tests: [], label: "Standard"}};
const study = (over = {}, d = {difference: 4, low: 3, high: 5}) => ({started: "2026-12-05T00:00:00Z", source: {commit: "abcdef0"}, study: {
  mode: "wall-clock", rounds: 30, converged: true, base: "chrome", hostLoad: {max: 2, limit: 4}, confidence: {level: 0.95}, gate: {passed: false},
  arms: {chrome: {clean: {median: 10, low: 9, high: 11}}, standard: {clean: {median: 14, low: 13, high: 15}}}, overhead: {standard: {clean: d}}, ...over}});

test("only a quiet, converged, narrow elapsed-time study settles a timing finding", () => {
  assert.match(findingRows(findings, card, "standard", study()), /class="st done">Fixed/);
  assert.match(findingRows(findings, card, "standard", study({}, {difference: 9, low: 8, high: 10})), /class="st open">Open/);
  assert.match(findingRows(findings, card, "standard", study({}, {difference: 6, low: 4, high: 8})), /Not settled.*straddles/);
  assert.match(findingRows(findings, card, "standard", study({hostLoad: {max: 90, limit: 4}})), /Not settled.*busy/);
  assert.match(findingRows(findings, card, "standard", study({mode: "work"})), /Not settled.*not an elapsed-time study/);
  assert.match(findingRows(findings, card, "standard", study({converged: false})), /Not settled.*too wide/);
  assert.match(findingRows(findings, card, "standard", study({}, {difference: 0, low: -9, high: 5})), /Not settled.*too wide/);
  assert.match(findingRows(findings, card, "standard", study({confidence: undefined})), /Not settled.*old study/);
});

test("the speed section names the paired method, the load and the gate, and keeps old studies' wording", () => {
  const fresh = costSection(study({hostLoad: {max: 90, limit: 4}}));
  assert.match(fresh, /paired Hodges–Lehmann.*did not pass it.*reached 90 against a quiet limit of 4, so its elapsed times settle nothing/);
  assert.match(costSection(study({gate: {passed: true}})), /passed it\. The 1-minute load reached 2 against a quiet limit of 4\./);
  assert.match(costSection(study({confidence: undefined, target: 0.05})), /within 5% of it/);
});
