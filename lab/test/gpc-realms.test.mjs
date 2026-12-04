import assert from "node:assert/strict";
import {test} from "node:test";
import {classifyHeader, summarizeHeaders, summarizeRows, REALMS} from "../research/gpc-realms.mjs";

test("a single exact Sec-GPC value expresses the preference", () => {
  assert.equal(classifyHeader(["Sec-GPC", "1", "Accept", "text/html"]), "opt-out");
  assert.equal(classifyHeader(["sec-gpc", "0"]), "invalid");
  assert.equal(classifyHeader(["Sec-GPC", "1", "sec-gpc", "1"]), "invalid");
  assert.equal(classifyHeader(["Accept", "text/html"]), "omitted");
});

test("an omitted header differs from a request that never arrived", () => {
  assert.equal(summarizeHeaders(), "not-received");
  assert.equal(summarizeHeaders(["omitted"]), "omitted");
  assert.equal(summarizeHeaders(["opt-out", "opt-out"]), "opt-out");
  assert.equal(summarizeHeaders(["opt-out", "omitted"]), "mixed");
});

test("receiver evidence is kept even when a realm cannot report a DOM value", () => {
  const results = [{realm: "document", signal: "true"}, null, {realm: "same-frame", signal: "true"}];
  const received = new Map([["entry/document", ["opt-out"]], ["entry/cross-frame", ["omitted"]]]);
  const rows = summarizeRows(results, received);
  assert.equal(rows.length, REALMS.length);
  assert.deepEqual(rows[0], {realm: "document", navigator: "true", entry: "opt-out", fetch: "not-received"});
  assert.deepEqual(rows[2], {realm: "cross-frame", navigator: "no-reply", entry: "omitted", fetch: "not-received"});
});
