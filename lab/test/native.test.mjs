import test from "node:test";
import assert from "node:assert/strict";
import {nativeReport} from "../lib/native.mjs";

const card = (bits, links, lies, tracked) => ({fingerprint: {bits, linksSites: links, lies}, tracking: {tracked}, cost: {loadMs: 20}});
const cases = (a, b, c) => [{id: "hsts:across sites", title: "HSTS supercookie", tracked: a, evidence: "e1", mechanism: "m"},
  {id: "favicon:x", title: "Favicon cache", tracked: b, evidence: "e2", mechanism: "m"}, {id: "etag:y", title: "ETag", tracked: c, evidence: "e3", mechanism: "m"}];
const run = (configs) => ({source: {commit: "c"}, chrome: "Chrome/158", configs});

test("protection credit needs plain Chrome to show the technique working first", () => {
  const report = nativeReport(run({
    chrome: {label: "Chrome", card: card(84, true, 0, 2), suite: cases(true, false, true), detail: {lies: []}},
    standard: {label: "Standard", card: card(84, true, 1, 1), suite: cases(true, false, false), detail: {lies: [{api: "Navigator.x", checks: ["toString is not native"]}]}},
    strict: {label: "Strict", card: card(84, true, 0, 0), suite: cases(false, false, false), detail: {lies: []}},
  }));
  const by = Object.fromEntries(report.checks.map((c) => [c.id, c.status]));
  assert.equal(report.qualification, "PASS");
  assert.equal(by["tracking:control"], "PASS");
  assert.equal(by["tracking:standard:hsts:across sites"], "LEAK");
  assert.equal(by["tracking:standard:favicon:x"], "NOT COVERED", "Chrome itself stopped it: no credit");
  assert.equal(by["tracking:standard:etag:y"], "PASS");
  assert.equal(by["tracking:standard:lies"], "LEAK");
  assert.equal(by["tracking:strict:suite"], "PASS");
  assert.equal(by["tracking:strict:fingerprint"], "LEAK");
  assert.deepEqual(report.exposures.map((e) => e.id), ["tracking:standard:hsts:across sites", "tracking:standard:fingerprint"]);
  assert.equal(new Set(report.checks.map((c) => c.id)).size, report.checks.length, "ids are unique");
  assert.ok(report.checks.every((c) => c.id.length <= 160 && c.detail.length <= 1200));
});

test("a failed level or a missing control fails qualification instead of earning credit", () => {
  const noControl = nativeReport(run({standard: {label: "Standard", card: card(84, true, 0, 0), suite: cases(false, false, false), detail: {lies: []}}}));
  assert.equal(noControl.qualification, "FAIL");
  assert.ok(noControl.checks.filter((c) => /hsts|favicon|etag/.test(c.id)).every((c) => c.status === "NOT COVERED"), "no control, no credit");
  const failed = nativeReport(run({chrome: {label: "Chrome", card: card(84, true, 0, 1), suite: cases(true, false, false), detail: {lies: []}},
    strict: {label: "Strict", error: "Chrome did not start"}}));
  assert.equal(failed.qualification, "FAIL");
  assert.equal(failed.checks.find((c) => c.id === "tracking:strict:run").status, "ERROR");
});
