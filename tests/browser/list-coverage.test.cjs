"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const dnr = require("../../browser/core/dnr.js");
const coverage = require("../../scripts/lib/list-coverage.cjs");

test("host accounting conserves source rows and counts folded threat block+redirect slots", () => {
  const names = ["one.example", "sub.two.example", "two.example", "one.example", "three.example"];
  const sources = [{id: "first", entries: 2, excludedAddresses: 2}, {id: "second", entries: 3}];
  const compiled = dnr.compileList("threats", names, {chunk: 2, warningUrl: "chrome-extension://danbhmcinakkkkbobacafgidgkfibfmg/warning.html"});
  const rows = coverage.hostCoverage("threats", {names, sources}, JSON.parse(JSON.stringify(compiled.rules)));
  // first touches the one.example chunk and the two.example chunk, even
  // though sub.two.example is covered by the second list's parent.
  assert.deepEqual(rows[0], {...coverage.createRow("first"), sourceRows: 4, enforcedRows: 1, duplicateRows: 1, nativeRules: 4,
    dropped: {"IP literal omitted (host-only source layer)": 2}});
  assert.deepEqual(rows[1], {...coverage.createRow("second"), sourceRows: 3, enforcedRows: 2, duplicateRows: 1, nativeRules: 4});
  assert.equal(compiled.rules.length, 4, "per-source native slots are nonadditive");
  const trackers = dnr.compileList("trackers", names, {chunk: 2});
  const trackerRows = coverage.hostCoverage("trackers", {names, sources}, trackers.rules);
  assert.equal(trackerRows[1].partialRows, 3, "DNS host data does not block top-level navigations in the companion");
  assert.throws(() => coverage.hostCoverage("trackers", {names, sources: [{id: "broken", entries: 1}]}, trackers.rules), /do not reconcile/);
});

test("click-through accounting uses the emitted host conditions and excludes protected hops", () => {
  const protectedHost = dnr.FUNCTIONAL_HOSTS.find(d => d.includes("."));
  const source = ["# heading", "click.shop.example", "x.click.shop.example", "click.shop.example",
    "t.co", "shop.example", protectedHost, "invalid_domain.example"].join("\n");
  const rules = dnr.compilePrivacy({bounceDomains: source.split("\n")}).bounce;
  const row = coverage.clickthroughCoverage(source, rules);
  assert.equal(row.sourceRows, 7);
  assert.equal(row.enforcedRows, 1);
  assert.equal(row.duplicateRows, 3);
  assert.equal(row.nativeRules, 1);
  assert.deepEqual(row.dropped, {"click-through source is not a registrable subdomain": 1,
    "protected payment/sign-in/console/candidate host": 1, "invalid hostname": 1});
});

test("report categories conserve exact reasons and don't conflate slot cuts with regex complexity", () => {
  const row = {...coverage.createRow("fixture"), sourceRows: 20, enforcedRows: 2, duplicateRows: 3,
    controlRows: 1, nativeRules: 2, partialRows: 1};
  for (const reason of ["$removeparam: literal unsupported", "$redirect missing surrogate", "$redirect-rule unsupported",
    "$csp", "$header: regex unsupported", "$permissions", "$replace", "denyallow= entries DNR cannot express",
    "to= entries DNR cannot express", "unsupported request method", "$strict3p", "$popup only",
    "regular expression exceeds supported counted-repetition expansion budget", "over the regular-expression rule budget"])
    coverage.drop(row, reason);
  const table = coverage.formatCoverage([row]);
  assert.match(table, /fixture \| 20 \| 2 \| 3 \| 1 \| 1 \| 14 \| 2/);
  assert.match(table, /fixture \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1/);
  assert.equal(coverage.reasonBin("regular expression exceeds supported counted-repetition expansion budget"), "regex too complex");
  assert.equal(coverage.reasonBin("over the regular-expression rule budget"), "budget");
  assert.throws(() => coverage.formatCoverage([{...row, sourceRows: 21}]), /does not reconcile/);
});
