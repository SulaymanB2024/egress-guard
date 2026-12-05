"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const abp = require("../../scripts/lib/abp-dnr.cjs");
const coverage = require("../../scripts/lib/list-coverage.cjs");
const dnr = require("../../browser/core/dnr.js");

test("global $badfilter, MV3 branches and duplicate conditions preserve exact source counts", () => {
  const a = "||one.example^$image\n||one.example^$image\n||two.example^$script\n";
  const b = "!#if ext_ubol\n||two.example^$script,badfilter\n!#else\n||three.example^\n!#endif\n";
  const ctx = abp.collectPolicy(a).context;
  abp.collectPolicy(b, ctx);
  const one = abp.compileFilters(a, {context: ctx}), two = abp.compileFilters(b, {context: ctx});
  assert.equal(one.block.length, 1);
  assert.deepEqual(one.block[0].condition.requestDomains, ["one.example"]);
  assert.equal(one.stats.coverage.duplicateRows, 1);
  assert.equal(one.stats.coverage.dropped["disabled by $badfilter"], 1);
  assert.equal(two.stats.coverage.controlRows, 1);
  assert.equal(two.stats.coverage.dropped["inactive platform branch"], 1);
  coverage.validateRow({...one.stats.coverage, id: "one"});
  coverage.validateRow({...two.stats.coverage, id: "two"});
  assert.throws(() => abp.collectPolicy("!#if unrecognized_platform\n||bad.example^\n!#endif"), /unknown filter conditional/);
  const uppercase = abp.compileFilters("||one.example^\n||one.example^$BADFILTER\n||two.example^$~important\n");
  assert.equal(uppercase.block.length + uppercase.important.length, 0);
  assert.equal(uppercase.stats.coverage.controlRows, 1);
});

test("method intersection, combined destination conditions, document exceptions never widen scope", () => {
  const p = abp.parseLine("||target.example/collect$xhr,method=post|get|~get,to=target.example|~a.target.example,denyallow=b.target.example");
  assert.deepEqual(p.condition.requestMethods, ["post"]);
  assert.equal(p.condition.excludedRequestMethods, undefined);
  assert.deepEqual(p.condition.requestDomains, ["target.example"]);
  assert.deepEqual(p.condition.excludedRequestDomains.sort(), ["a.target.example", "b.target.example"]);
  assert.ok(abp.parseLine("||target.example^$method=post|~post").drop);
  assert.ok(abp.parseLine("@@||target.example^$document,domain=other.example").drop);
  assert.deepEqual(abp.parseLine("@@||target.example^$document,domain=sub.target.example").condition.initiatorDomains, ["sub.target.example"]);
  assert.ok(abp.parseLine("@@|https://target.example/safe.js$script").exception);
});

test("modifier exceptions do not become general allows; standalone redirects require a surviving block", () => {
  const c = abp.compileFilters([
    "||target.example^$csp=script-src 'none'",
    "@@||safe.target.example^$csp",
    "||safe.target.example/ads.js$script",
    "||target.example/standalone.js$script,redirect-rule=noopjs",
    "||target.example/paired.js$script",
    "||target.example/paired.js$script,redirect-rule=noopjs",
    "||target.example/unknown.js$script,redirect=not-a-local-file",
    "||target.example/late.js$script,header=x-test:/complex.*/",
  ].join("\n"));
  assert.equal(c.allow.length, 0);
  assert.deepEqual(c.block.find(r => r.action.type === "modifyHeaders").condition.excludedRequestDomains, ["safe.target.example"]);
  assert.ok(c.block.some(r => r.action.type === "block" && r.condition.urlFilter === "||safe.target.example/ads.js"));
  assert.deepEqual(c.block.filter(r => r.action.type === "redirect").map(r => r.condition.urlFilter), ["||target.example/paired.js"]);
  assert.ok(Object.keys(c.stats.dropped).some(r => r.includes("$redirect-rule")));
  assert.ok(Object.keys(c.stats.dropped).some(r => r.includes("$header")));
});

test("bulk typed host folding is a narrowed image predicate, not a hostname-wide block", () => {
  const c = abp.compileFilters("email.one.example$image\nclick.two.example$image\n", {narrowMailHosts: true});
  assert.equal(c.block.length, 1);
  assert.deepEqual(c.block[0].condition.requestDomains, ["click.two.example", "email.one.example"]);
  assert.deepEqual(c.block[0].condition.resourceTypes, ["image"]);
  assert.equal(c.stats.coverage.partialRows, 2);
});

test("stronger host and exact-predicate subsumption removes redundant static work, not prefix siblings", () => {
  const ctx = abp.newContext();
  const stronger = abp.compileFilters("||ads.example^\n/PIXEL.GIF\n", {context: ctx, priorityFor: () => 3});
  assert.equal(stronger.block.length, 2);
  const lower = abp.compileFilters([
    "||sub.ads.example/collect$script", "||ads.example^$image", "/pixel.gif",
    "||ads.example", "||ads.example-other.test/collect", "/pixel.gif$match-case",
    "||sub.dns.example/a.js$script",
  ].join("\n"), {context: ctx, priorityFor: () => 1, coveredHosts: new Set(["dns.example"])});
  assert.equal(lower.stats.coverage.duplicateRows, 4);
  assert.equal(lower.block.length, 3);
  assert.deepEqual(lower.block.map(r => r.condition.urlFilter), ["||ads.example", "||ads.example-other.test/collect", "/pixel.gif"]);
  coverage.validateRow({...lower.stats.coverage, id: "lower"});
  const redirect = abp.compileFilters("||a.example^\n||a.example/script.js$script\n||a.example/script.js$script,redirect-rule=noopjs\n");
  assert.ok(redirect.block.some(r => r.action.type === "redirect"), "a redundant path block can still witness its local standalone replacement");
});

test("shared pool contains only later positive nonregex rows; unbreak stays in guaranteed bank", async () => {
  const {compileFilterRulesets} = await import("../../scripts/build-browser.mjs");
  const initial = Object.values(compileFilterRulesets({}).rulesets).flat().length;
  const c = compileFilterRulesets({
    "ublock-unbreak": {text: "@@||allow.example/ad.js$script\n"},
    "adguard-base": {text: Array.from({length: 5}, (_, i) => `||a.example/ad-${i}.js$script`).join("\n")},
  }, {maxRules: initial + 3, globalPoolRules: 2});
  const row = c.stats["adguard-base"].coverage;
  assert.equal(row.enforcedRows, 2);
  assert.equal(row.optionalRows, 2);
  assert.equal(row.dropped["over the static rule budget"], 1);
  assert.equal(c.overflowSets["easylist-2"].length, 2);
  assert.ok(c.overflowSets["easylist-2"].every(r => r.action.type === "block" && !r.condition.regexFilter));
  assert.equal(c.rulesets["filter-allow"][0].priority, dnr.PRIORITY.easyprivacyAllow);
  assert.ok(c.rulesets["filter-allow"][0].priority < dnr.PRIORITY.hand);
  coverage.validateRow({...row, id: "adguard-base"});
});

test("imported guaranteed and shared-pool blocks participate in per-site easing", async () => {
  const {compileFilterRulesets} = await import("../../scripts/build-browser.mjs");
  const easing = require("../../browser/worker/easing.js");
  const hosts = require("../../browser/core/hosts.js");
  const initial = Object.values(compileFilterRulesets({}).rulesets).flat().length;
  const source = {"adguard-tracking": {text: "||privacy-one.example/collect.js$script\n||privacy-two.example/collect.js$script\n"},
    "adguard-base": {text: "||ad-new.example/banner.js$script\n"}};
  const compiled = compileFilterRulesets(source, {maxRules: initial + 1, globalPoolRules: 4});
  let syncs = 0;
  const worker = easing.create({chrome: {storage: {local: {get: async () => ({}), set: async () => {}}}},
    hosts, isThreat: async () => false, siteOfTab: () => "shop.com", suspectOf: () => null, sync: async () => {syncs++;}});
  await worker.loaded;
  for (const [id, host, path, category] of [
    ["easyprivacy", "privacy-one.example", "/collect.js", "easyprivacy"],
    ["easyprivacy-2", "privacy-two.example", "/collect.js", "easyprivacy"],
    ["easylist-2", "ad-new.example", "/banner.js", "easylist"],
  ]) {
    const rules = compiled.rulesets[id] || compiled.overflowSets[id];
    const block = rules.find(rule => rule.condition.urlFilter === `||${host}${path}`);
    assert.equal(block.action.type, "block");
    assert.equal(dnr.categoryOf(id), category, "same categoryOf path as background-chrome's listOf");
    const request = {tabId: 1, url: `https://${host}${path}`, type: "script"};
    const event = {list: dnr.categoryOf(id)};
    worker.observe(request, event);
    assert.deepEqual(await worker.signal("shop.com", "pause", {named: host}), []);
    const evidence = worker.state().evidence[`shop.com ${host}`];
    evidence.at = evidence.firm = [Date.now() - 60000];
    worker.observe(request, event);
    assert.deepEqual(await worker.signal("shop.com", "pause", {named: host}), [{site: "shop.com", host, list: category}]);
    const eased = worker.compile({firstId: 700000}).filter(rule => rule.condition.requestDomains.includes(host));
    assert.deepEqual(eased.map(rule => rule.action.type), ["allow", "modifyHeaders"]);
    assert.ok(eased[0].priority > block.priority && eased[0].priority < dnr.PRIORITY.threat);
    assert.deepEqual(eased[0].condition.topDomains, ["shop.com"]);
    assert.ok(!eased[0].condition.resourceTypes.includes("main_frame"));
  }
  assert.equal(syncs, 3);
  assert.equal(worker.forSite("shop.com").length, 3);
  assert.deepEqual(worker.forSite("other.com"), []);
  await worker.again("shop.com", "ad-new.example");
  assert.ok(!worker.compile({firstId: 700000}).some(rule => rule.condition.requestDomains.includes("ad-new.example")));
});
