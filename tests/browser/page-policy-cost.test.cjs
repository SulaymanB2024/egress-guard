"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const policy = require("../../browser/core/param-policy.js");

test("link catalogs compile only on first use, with no lost first-click protection", () => {
  let constructors = 0;
  const context = vm.createContext({URL, TextDecoder, Uint8Array,
    RegExp: function (...args) { constructors++; return new RegExp(...args); }});
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../../browser/core/links.js"), "utf8"), context);
  const links = context.EGLinks;
  assert.equal(constructors, 0, "a page with no link activity builds no regex registry");
  assert.equal(links.wrapperOf(null), null);
  assert.equal(links.scannerOf("a".repeat(8200)), null);
  assert.equal(links.emailCandidateOf(undefined), null);
  assert.equal(constructors, 0);
  const target = "https://destination.example/read?keep=1";
  const wrapped = "https://www.google.com/url?q=" + encodeURIComponent(target);
  assert.equal(links.wrapperOf(wrapped).id, "google");
  assert.equal(constructors, links.WRAPPERS.length * 2);
  const wrappedCount = constructors;
  assert.equal(links.unwrap(wrapped, {from: "www.google.com"}).url, target);
  assert.ok(links.unwrap(wrapped, {from: "publisher.example"}).error, "keep the redirector's own safety check");
  assert.ok(links.unwrap("https://www.google.com/url?q=javascript:alert(1)", {from: "www.google.com"}).error);
  assert.equal(constructors, wrappedCount);
  const scanner = "https://nam01.safelinks.protection.outlook.com/?url=" + encodeURIComponent(target);
  assert.equal(links.scannerOf(scanner).id, "safelinks");
  assert.equal(links.scanned(scanner).url, target);
  assert.equal(constructors, wrappedCount + links.SCANNERS.length + links.EMAIL_TRACKERS.length);
  const scannerCount = constructors;
  assert.equal(links.emailCandidateOf("https://ordinary.example/read"), null);
  assert.equal(constructors, scannerCount + links.EMAIL_TRACKERS.filter(w => w.candidateDnr).length);
  const done = constructors;
  for (let i = 0; i < 5; i++) {
    links.scannerOf(scanner);
    links.wrapperOf(wrapped);
    links.emailCandidateOf("https://ordinary.example/read");
  }
  assert.equal(constructors, done);
});

const group = (names, {include = [], exclude = [], labels = [], prefixes = []} = {}) =>
  ({names, include, exclude, excludeLabels: labels, excludeLabelPrefixes: prefixes});
const data = groups => ({schema: 1, generated: true, disabled: false, groups});
const exceptions = () => Array.from({length: 16}, (_, i) => "kept" + i + ".example");

test("shared parameter data is validated once, but every scoped exception and name keeps its decision", () => {
  const exclude = exceptions();
  const input = data([
    group(["first_tracking", "duplicate"], {exclude}),
    group(["second_tracking", "duplicate"], {exclude}),
    group(["site_tracking"], {include: ["news.example"], exclude}),
    group(["label_tracking"], {labels: ["account"], prefixes: ["pay"]}),
  ]);
  const prepared = policy.prepare(input);
  assert.ok(prepared);
  assert.notEqual(prepared.globals[0].exclude, exclude, "caller-owned data is not frozen or mutated");
  assert.equal(prepared.globals[0].exclude, prepared.globals[1].exclude);
  assert.ok(Object.isFrozen(prepared.globals[0].exclude));
  assert.deepEqual([...policy.namesFor("news.example", input)], ["first_tracking", "duplicate", "second_tracking", "label_tracking", "site_tracking"]);
  assert.deepEqual([...policy.namesFor("sub.kept2.example", input)], ["label_tracking"]);
  assert.deepEqual([...policy.namesFor("notkept2.example", input)], ["first_tracking", "duplicate", "second_tracking", "label_tracking"]);
  assert.deepEqual([...policy.namesFor("account.news.example", input)], ["first_tracking", "duplicate", "second_tracking", "site_tracking"]);
  assert.deepEqual([...policy.namesFor("payments.news.example", input)], ["first_tracking", "duplicate", "second_tracking", "site_tracking"]);
});

test("reuse does not skip the field validator, mutation check, or logical cell budget", () => {
  const shared = exceptions();
  const mutable = data([
    group(["first_tracking"], {exclude: shared}),
    {...group(["second_tracking"]), get exclude() {
      shared[3] = "not a host";
      return shared;
    }},
  ]);
  assert.equal(policy.prepare(mutable), null, "an input changed between groups must still fail closed");
  const names = Array.from({length: 8}, (_, i) => `key[${i}]`);
  assert.equal(policy.prepare(data([group(names), group(["tracking"], {exclude: names})])), null,
    "the same raw array is validated for each field's language");
  const sparse = exceptions();
  delete sparse[2];
  assert.equal(policy.prepare(data([group(["tracking"], {exclude: sparse})])), null);
  const growing = exceptions();
  Object.defineProperty(growing, 0, {get() {
    growing.push("extra.example");
    return "kept0.example";
  }});
  assert.equal(policy.prepare(data([group(["tracking"], {exclude: growing})])), null,
    "a changed array length cannot escape the logical cell count");
  const long = Array.from({length: 3000}, (_, i) => "host" + i + ".example");
  assert.equal(policy.prepare(data(Array.from({length: 70}, (_, i) =>
    group(["tracking" + i], {exclude: long})))), null, "logical, not unique, cells are bounded");
});
