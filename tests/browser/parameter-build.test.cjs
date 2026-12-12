"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const vm = require("node:vm");
const load = () => import("../../scripts/build-browser.mjs");
const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), "eg-parameter-build-"));
const source = {id: "url-tracking", name: "AdGuard/uBO – URL Tracking Protection", url: "fixture", license: {name: "GPL-3.0", url: "fixture"},
  sha256: "a".repeat(64), fetched_at: Date.now() / 1000, stale: false};

test("tracking source uses its own exact identity and never invents a date from its template", async () => {
  const {FILTER_LISTS, checkFilterBody} = await load();
  const spec = FILTER_LISTS.find(item => item.id === "url-tracking");
  const body = `! Title: ${spec.name}\n! License: ${spec.license.url}\n! Homepage: https://github.com/uBlockOrigin/uAssets\n! Last modified: %timestamp%\n` +
    "$removeparam=fixture_tracking\n".repeat(spec.minimum);
  const receipt = checkFilterBody(spec, Buffer.from(body));
  assert.equal(receipt.last_modified, null);
  assert.equal(receipt.version, null);
  assert.equal(receipt.filters, spec.minimum);
  for (const changed of [body.replace(spec.name, "Wrong source"), body.replace(spec.license.url, "https://elsewhere.example/license"),
    body + `! Title: ${spec.name}\n`, body.trimEnd(), body.replaceAll("$removeparam=fixture_tracking", "||unrelated.example^")]) {
    assert.throws(() => checkFilterBody(spec, Buffer.from(changed)));
  }
  assert.equal(checkFilterBody(spec, Buffer.from(body + "example.test##.fixture-ad\n")).filters, spec.minimum + 1,
    "incidental non-parameter data is bounded and left to the separate compiler");
});

test("built worker and content receive the same exception-aware parameter policy and hash", async () => {
  const {build} = await load(), out = temp();
  try {
    const text = "$removeparam=fixture_tracking\n$removeparam=utm_source\n@@||safe.example^$removeparam=utm_source\n";
    const summary = build({out, filters: {"url-tracking": {text, source}}});
    const chrome = path.join(out, "chrome"), worker = fs.readFileSync(path.join(chrome, "background.js"), "utf8");
    const generated = fs.readFileSync(path.join(chrome, "core/param-data.js"), "utf8");
    assert.ok(worker.includes(generated), "worker must use generated policy, never the source placeholder");
    const stamp = JSON.parse(fs.readFileSync(path.join(chrome, "rules/build.json")));
    assert.equal(stamp.parameter_policy_sha256, crypto.createHash("sha256").update(generated).digest("hex"));
    assert.equal(summary.coverage.parameters.available, true);
    assert.ok(summary.parameters.importedRules > 0);
    const content = vm.createContext({URL});
    for (const file of ["core/param-data.js", "core/param-policy.js", "core/params.js"]) vm.runInContext(fs.readFileSync(path.join(chrome, file), "utf8"), content);
    const background = vm.createContext({URL, TextEncoder, crypto: crypto.webcrypto});
    vm.runInContext(worker.split("// ---- background-chrome.js")[0], background);
    const protectedUrl = "https://safe.example/read?utm_source=keep&fixture_tracking=remove&q=a%2Bb";
    const ordinaryUrl = "https://news.example/read?utm_source=remove&fixture_tracking=remove&q=a%2Bb";
    for (const context of [content, background]) {
      assert.equal(context.EGParams.clean(protectedUrl).url, "https://safe.example/read?utm_source=keep&q=a%2Bb");
      assert.equal(context.EGParams.clean(ordinaryUrl).url, "https://news.example/read?q=a%2Bb");
    }
    const manifest = JSON.parse(fs.readFileSync(path.join(chrome, "manifest.json")));
    const scripts = manifest.content_scripts.find(item => item.js.includes("core/params.js")).js;
    assert.ok(scripts.indexOf("core/param-data.js") < scripts.indexOf("core/param-policy.js"));
    assert.ok(scripts.indexOf("core/param-policy.js") < scripts.indexOf("core/params.js"));
    const rules = JSON.parse(fs.readFileSync(path.join(chrome, "rules/params.json")));
    for (const rule of rules) {
      assert.equal(rule.priority, 9);
      assert.deepEqual(rule.condition.resourceTypes, ["main_frame"]);
      assert.deepEqual(rule.condition.requestMethods, ["get"]);
    }
    assert.match(fs.readFileSync(path.join(chrome, "NOTICE.txt"), "utf8"), /AdGuard\/uBO[\s\S]*GPL-3\.0/);
    assert.doesNotMatch(fs.readFileSync(path.join(out, "firefox/core/param-data.js"), "utf8"), /fixture_tracking/);
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

test("a quarantined parameter receipt remains reduced and full publication preserves last-good output", async () => {
  const {build} = await load(), out = temp();
  const filters = {"url-tracking": {source, text: "$removeparam=fixture_tracking\n@@/unrepresentable*path$removeparam=fixture_tracking\n$removeparam=another_tracking\n"}};
  try {
    fs.mkdirSync(path.join(out, "chrome")); fs.writeFileSync(path.join(out, "chrome/last-good"), "unchanged");
    assert.throws(() => build({out, filters, requireComplete: true}));
    assert.equal(fs.readFileSync(path.join(out, "chrome/last-good"), "utf8"), "unchanged");
    const reduced = build({out, filters});
    assert.equal(reduced.coverage.complete, false);
    assert.equal(reduced.coverage.parameters.reduced, true);
    assert.ok(reduced.coverage.parameters.quarantined.includes("fixture_tracking"));
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

test("a named quarantine acknowledgment preserves every other complete-build gate", async () => {
  const {build, feedSpecs, FILTER_LISTS} = await load(), out = temp();
  const lists = Object.fromEntries(Object.entries(feedSpecs("pro.plus")).map(([kind, specs]) => [kind, {
    names: ["fixture.example"], required: specs.map(spec => spec.id), sources: specs.map(spec => ({...spec,
      updated_at: Date.now() / 1000, sha256: "b".repeat(64)})),
  }]));
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {source: {...source, ...spec},
    text: spec.kind === "parameters" ? "$removeparam=fixture_tracking\n@@/unrepresentable*path$removeparam=fixture_tracking\n$removeparam=another_tracking\n"
      : spec.kind === "domains" ? "link.fixture.example\n" : "||tracker.example^\n"}]));
  try {
    assert.throws(() => build({out, lists, filters, requireComplete: true}), /allow-parameter-quarantine/);
    const accepted = build({out, lists, filters, requireComplete: true, allowParameterQuarantine: ["fixture_tracking"]});
    assert.equal(accepted.coverage.complete, false, "review never relabels a reduced source as complete");
    assert.deepEqual(accepted.coverage.parameters.reviewedQuarantined, ["fixture_tracking"]);
    assert.deepEqual(accepted.coverage.missing, []);
    fs.writeFileSync(path.join(out, "chrome/last-good"), "unchanged");
    assert.throws(() => build({out, lists, filters, requireComplete: true, allowParameterQuarantine: ["wrong_name"]}), /Incomplete browser coverage/);
    const missing = {...filters}; delete missing.easyprivacy;
    assert.throws(() => build({out, lists, filters: missing, requireComplete: true, allowParameterQuarantine: ["fixture_tracking"]}), /easyprivacy/);
    const unsafe = {...filters, "url-tracking": {...filters["url-tracking"], text: filters["url-tracking"].text + "@@*$removeparam\n"}};
    assert.throws(() => build({out, lists, filters: unsafe, requireComplete: true, allowParameterQuarantine: ["fixture_tracking"]}), /Incomplete browser coverage/);
    const otherQuarantine = {...filters, "url-tracking": {...filters["url-tracking"], text: filters["url-tracking"].text + "@@/another*pattern$removeparam=another_tracking\n"}};
    assert.throws(() => build({out, lists, filters: otherQuarantine, requireComplete: true, allowParameterQuarantine: ["fixture_tracking"]}), /Incomplete browser coverage/);
    assert.equal(fs.readFileSync(path.join(out, "chrome/last-good"), "utf8"), "unchanged");
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

// Test the assembled worker, not just the static compiler. A policy-protected
// name must never become "unknown" to the click cleaner or learner.
test("clicks, learner and preexisting learned rules respect generated policy ownership", async () => {
  const {build} = await load(), out = temp();
  try {
    const text = [
      "$removeparam=fixture_tracking", "@@||safe.example^$removeparam=fixture_tracking",
      "$removeparam=utm_source", "@@||safe.example^$removeparam=utm_source",
      "@@||keep.example^$removeparam", "||shop.example^$removeparam=shop_click",
      "$removeparam=preserve_this", "@@/unsupported*path$removeparam=preserve_this",
      "$removeparam=bad_id", "$removeparam=bad_id,badfilter",
      "@@||exempt.example^$removeparam=only_exception", "||example.org/page$removeparam=unsupported_id",
    ].join("\n") + "\n";
    const result = build({out, filters: {"url-tracking": {text, source}}});
    assert.deepEqual(result.coverage.parameters.quarantined, ["preserve_this"]);
    const ctx = vm.createContext({URL, TextEncoder, crypto: crypto.webcrypto});
    vm.runInContext(fs.readFileSync(path.join(out, "chrome/background.js"), "utf8").split("// ---- background-chrome.js")[0], ctx);
    const {EGParams: params, EGDecorations: decorations, EGHosts: hosts} = ctx;
    const uid = "4f9a1c7e2b8d", domain = "publisher.example";
    const clicked = url => params.clean(params.cleanUnknownCrossSite(url, domain, hosts.siteOf)).url;
    const keep = ["fixture_tracking", "utm_source", "shop_click", "preserve_this", "bad_id", "only_exception", "unsupported_id"];
    const url = "https://safe.example/read?" + keep.map(name => name + "=" + uid).join("&") + "&q=one%20two&bare#end";
    assert.equal(clicked(url), url);
    assert.equal(clicked(url.replace("fixture_tracking", "fixtur%65_tracking")), url.replace("fixture_tracking", "fixtur%65_tracking"));
    assert.equal(clicked(url.replace("fixture_tracking", "FIXTURE_TRACKING")), url.replace("fixture_tracking", "FIXTURE_TRACKING"));
    assert.equal(clicked("https://checkout.keep.example/r?novel_uid=" + uid), "https://checkout.keep.example/r?novel_uid=" + uid);
    assert.equal(clicked("https://shop.example/r?novel_uid=" + uid + "&fixture_tracking=old&shop_click=old&fbclid=x&q=1"), "https://shop.example/r?q=1");
    assert.equal(clicked("https://notsafe.example/r?fixture_tracking=old&utm_source=news"), "https://notsafe.example/r");
    for (const name of keep) assert.equal(decorations.eligibleName(name), false, name);
    const seen = decorations.createState();
    assert.equal(decorations.candidates(url).length, 0);
    assert.equal(decorations.candidates("https://keep.example/r?novel_uid=" + uid).length, 0);
    assert.equal(decorations.candidates("https://shop.example/checkout?novel_uid=" + uid).length, 0);
    decorations.observeNavigation(seen, {from: domain, to: "shop.example", found: [{name: "preserve_this", key: "1"}]});
    assert.equal(Object.keys(seen.names).length, 0);
    const rules = decorations.compile([...keep, "novel_uid"].map(subject => ({subject, off: []})), {firstId: 811000, priority: 9});
    assert.equal(rules.length, 2);
    for (const rule of rules) {
      assert.ok(rule.condition.excludedRequestDomains.includes("keep.example"));
      const removed = rule.action.redirect.transform.queryTransform.removeParams;
      assert.ok(removed.includes("novel_uid") && removed.includes("fbclid"));
      for (const name of keep) assert.ok(!removed.includes(name), name);
    }
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

test("invalid or disabled policy never falls back to token heuristics or learned removals", () => {
  const group = {names: ["managed"], include: [], exclude: []};
  const valid = {schema: 1, generated: true, disabled: false, groups: [group]};
  for (const data of [{...valid, disabled: true}, {...valid, groups: null}, {...valid, reservedNames: ["broken name"]},
    {...valid, quarantined: ["invalid name"]}, {...valid, reservedNames: null}, {...valid, schema: 20}, {...valid, generated: false, available: true}]) {
    const ctx = vm.createContext({URL, EGParamData: data});
    for (const file of ["param-policy", "params", "decorations"]) {
      vm.runInContext(fs.readFileSync(path.join(__dirname, "../../browser/core/" + file + ".js"), "utf8"), ctx);
    }
    const url = "https://shop.example/?novel_uid=4f9a1c7e2b8d&managed=1";
    assert.equal(ctx.EGParams.cleanUnknownCrossSite(url, "other.example", h => h), url);
    assert.equal(ctx.EGParams.clean(url).url, url);
    assert.equal(ctx.EGDecorations.eligibleName("novel_uid"), false);
    assert.equal(ctx.EGDecorations.compile([{subject: "novel_uid"}], {firstId: 1, priority: 9}).length, 0);
  }
});

test("unrepresentable all-key entity exceptions disable learned rules only", () => {
  const data = {schema: 1, generated: true, disabled: false, groups: [], pathExcludedLabelPrefixes: ["pay"]};
  const ctx = vm.createContext({URL, EGParamData: data});
  for (const file of ["param-policy", "params", "decorations"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../../browser/core/" + file + ".js"), "utf8"), ctx);
  }
  const clean = host => ctx.EGParams.cleanUnknownCrossSite("https://" + host + "/?novel_uid=4f9a1c7e2b8d", "other.example", h => h);
  assert.equal(clean("news.example"), "https://news.example/");
  assert.equal(clean("checkout.payments.example"), "https://checkout.payments.example/?novel_uid=4f9a1c7e2b8d");
  assert.equal(ctx.EGDecorations.compile([{subject: "novel_uid"}], {firstId: 1, priority: 9}).length, 0);
});
