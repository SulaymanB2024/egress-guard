"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {spawnSync} = require("node:child_process");
const load = () => import("../../scripts/build-browser.mjs");
const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), "eg-build-receipts-"));

test("a medium fallback never acknowledges requested full threat coverage", async () => {
  const {buildCoverage, feedSpecs, FILTER_LISTS} = await load();
  const lists = Object.fromEntries(Object.entries(feedSpecs("pro.plus")).map(([kind, specs]) => [kind, {
    required: specs.map(spec => spec.id), sources: specs.map(spec => ({id: spec.id, updated_at: Date.now() / 1000}))
  }]));
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {source: {stale: false}}]));
  assert.equal(buildCoverage(lists, filters).complete, true);
  lists.threats.sources.find(source => source.id === "hagezi-threat-intel-full").id = "hagezi-threat-intel";
  assert.equal(buildCoverage(lists, filters).complete, false);
  assert.ok(buildCoverage(lists, filters).missing.includes("hagezi-threat-intel-full"));
  lists.threats.required = feedSpecs("pro.plus", "medium").threats.map(spec => spec.id);
  assert.equal(buildCoverage(lists, filters).complete, true, "explicitly selected medium is complete for that selection");
});

test("uncompilable required filters and disabled production size checks cannot report complete", async () => {
  const {buildCoverage, compileFilterRulesets, feedSpecs, FILTER_LISTS} = await load();
  const lists = Object.fromEntries(Object.entries(feedSpecs("pro.plus")).map(([kind, specs]) => [kind, {
    required: specs.map(spec => spec.id), sources: specs.map(spec => ({id: spec.id, updated_at: Date.now() / 1000}))
  }]));
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {source: {stale: false}, text: "||tracker.example^$unsupported-option\n"}]));
  const compiled = compileFilterRulesets(filters);
  const receipt = buildCoverage(lists, filters, compiled.stats);
  assert.equal(receipt.complete, false);
  assert.deepEqual(receipt.ineffective, FILTER_LISTS.filter(spec => !spec.kind ||
    spec.kind === "network").map(spec => spec.id));
  assert.equal(receipt.filterSyntax, "supported-subset");
  lists.trackers.development = true;
  assert.equal(buildCoverage(lists, filters).complete, false);
  assert.equal(buildCoverage(lists, filters).development, true);
});

test("a complete build refuses missing coverage before replacing any last-good output", async () => {
  const {build, buildCoverage} = await load();
  const out = temp();
  try {
    fs.mkdirSync(path.join(out, "chrome"));
    fs.writeFileSync(path.join(out, "chrome/last-good"), "unchanged");
    assert.throws(() => build({out, requireComplete: true}), /Incomplete browser coverage/);
    assert.equal(fs.readFileSync(path.join(out, "chrome/last-good"), "utf8"), "unchanged");
    const receipt = buildCoverage(null, null);
    assert.equal(receipt.complete, false);
    const {FILTER_LISTS} = await load();
    for (const name of ["urlhaus-filter", "phishing-army", "hagezi-threat-intel-full", "hagezi-pro.plus", "adguard-cname-ads", "adguard-cname-trackers",
      ...FILTER_LISTS.map(spec => spec.id)]) assert.ok(receipt.missing.includes(name), name);
    const reduced = build({out});
    const stamp = JSON.parse(fs.readFileSync(path.join(out, "chrome/rules/build.json")));
    assert.deepEqual(stamp.coverage, reduced.coverage);
    assert.equal(stamp.coverage.complete, false);
    assert.match(stamp.psl_sha256, /^[a-f0-9]{64}$/);
    assert.ok(fs.existsSync(path.join(out, "chrome/vendor/public_suffix_list.dat")));
    assert.ok(fs.existsSync(path.join(out, "chrome/semantic.html")));
    assert.ok(fs.existsSync(path.join(out, "chrome/privacy.html")));
    assert.ok(fs.existsSync(path.join(out, "chrome/core/cosmetic-selectors.js")));
    assert.ok(fs.existsSync(path.join(out, "chrome/core/browser-privacy.js")));
    const manifest = JSON.parse(fs.readFileSync(path.join(out, "chrome/manifest.json")));
    assert.ok(manifest.optional_permissions.includes("privacy"));
    assert.ok(manifest.permissions.includes("webNavigation"));
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

test("unsupported cosmetic exemptions are visible and cannot report complete coverage", async () => {
  const {buildCoverage, feedSpecs, FILTER_LISTS, build} = await load();
  const {compileCosmetics} = require("../../scripts/lib/cosmetic-compiler.cjs");
  const lists = Object.fromEntries(Object.entries(feedSpecs("pro.plus")).map(([kind, specs]) => [kind, {
    required: specs.map(spec => spec.id), sources: specs.map(spec => ({id: spec.id, updated_at: Date.now() / 1000})), domains: [],
  }]));
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {source: {stale: false}, text: "||tracker.example^\n##.adunit\n@@||example.com^$generichide,unknown-option"}]));
  const data = compileCosmetics([filters.easylist.text]);
  const receipt = buildCoverage(lists, filters, null, data);
  assert.equal(receipt.complete, false); assert.equal(receipt.cosmetics.reduced, true);
  assert.deepEqual(receipt.cosmetics.disabledFamilies, ["generic"]);
  assert.equal(receipt.cosmetics.genericRules, 1);
  const out = temp();
  try {
    fs.mkdirSync(path.join(out, "chrome")); fs.writeFileSync(path.join(out, "chrome", "last-good"), "unchanged");
    assert.throws(() => build({out, lists, filters, requireComplete: true}), /cosmetic coverage was reduced/);
    assert.equal(fs.readFileSync(path.join(out, "chrome", "last-good"), "utf8"), "unchanged");
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

test("second output publication failure restores both last-good folders", async () => {
  const {publishBuild} = await load();
  const out = temp();
  const stage = path.join(out, "stage"); fs.mkdirSync(stage);
  for (const name of ["chrome", "firefox"]) {
    fs.mkdirSync(path.join(out, name)); fs.writeFileSync(path.join(out, name, "version"), "old-" + name);
    fs.mkdirSync(path.join(stage, name)); fs.writeFileSync(path.join(stage, name, "version"), "new-" + name);
  }
  try {
    const rename = (a, b) => { if (a === path.join(stage, "firefox")) throw new Error("disk failure"); fs.renameSync(a, b); };
    assert.throws(() => publishBuild(stage, out, rename), /disk failure/);
    for (const name of ["chrome", "firefox"]) assert.equal(fs.readFileSync(path.join(out, name, "version"), "utf8"), "old-" + name);
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

test("filter download without Content-Length is canceled at the byte bound and never cached", async () => {
  const {loadFilters, FILTER_LISTS} = await load();
  const dir = temp(); const notes = []; let canceled = 0;
  const chunks = new Map(), chunkBytes = 1024 * 1024;
  const fetchImpl = async (url, options) => {
    assert.equal(options.redirect, "error");
    const body = new ReadableStream({
      pull(controller) { chunks.set(url, (chunks.get(url) || 0) + 1); controller.enqueue(new Uint8Array(chunkBytes)); },
      cancel() { canceled++; },
    });
    const response = new Response(body);
    Object.defineProperty(response, "url", {value: url});
    return response;
  };
  try {
    const result = await loadFilters(dir, {fetchImpl, allowMissing: true, log: note => notes.push(note)});
    assert.deepEqual(result, {});
    assert.equal(canceled, FILTER_LISTS.length);
    for (const spec of FILTER_LISTS) {
      const limit = spec.maxBytes || 16 * 1024 * 1024;
      assert.ok(chunks.get(spec.url) > limit / chunkBytes, spec.id + " stream reached its own bound");
      assert.ok(chunks.get(spec.url) <= limit / chunkBytes + 3, spec.id + " no unbounded buffering after rejection");
    }
    assert.ok(notes.some(note => /size limit|too large|exceeds/.test(note)), notes.join("\n"));
    for (const spec of FILTER_LISTS) assert.equal(fs.existsSync(path.join(dir, spec.id + ".txt")), false);
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});

test("domain and browser clocks expire independently of coverage and publication dates", async () => {
  const {buildCoverage, feedSpecs, FILTER_LISTS, freshnessReport} = await load();
  const now = 1900000000;
  const lists = Object.fromEntries(Object.entries(feedSpecs("pro.plus")).map(([kind, specs]) => [kind, {
    sources: specs.map(spec => ({id: spec.id, updated_at: now - 172800})),
  }]));
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {source: {fetched_at: now - 86400}}]));
  lists.cname.sources[0].published_at = now - 10 * 86400;
  const check = () => buildCoverage(lists, filters, null, null, null, {now});
  const first = check();
  assert.equal(first.complete, true);
  assert.deepEqual(first.stale, []);
  assert.deepEqual(freshnessReport(first, now).olderPublications, ["adguard-cname-ads"]);
  const elapsed = freshnessReport(first, now + 1);
  assert.equal(elapsed.fresh, false);
  assert.equal(elapsed.stale.length, FILTER_LISTS.length + 6);
  lists.threats.sources[0].updated_at = now + 1;
  filters.easyprivacy.source.fetched_at = null;
  delete filters.easylist;
  const receipt = check();
  assert.deepEqual(receipt.stale, ["urlhaus-filter", "easyprivacy"]);
  assert.deepEqual(receipt.missing, ["easylist"]);
  const report = freshnessReport(receipt, now);
  assert.deepEqual(report.invalid, receipt.stale);
  assert.deepEqual(report.missing, receipt.missing);
  assert.throws(() => freshnessReport({stale: []}, now), /source dates/i);
  const trimmed = {...first, sourceDates: first.sourceDates.slice(1)};
  assert.throws(() => freshnessReport(trimmed, now), /source dates/i);
  const duplicated = structuredClone(first);
  duplicated.sourceDates[1] = duplicated.sourceDates[0];
  assert.throws(() => freshnessReport(duplicated, now), /duplicate source dates/i);
});

test("requiring fresh sources fails before publishing either browser folder", async () => {
  const {build, feedSpecs, FILTER_LISTS} = await load(), out = temp();
  const now = Math.floor(Date.now() / 1000);
  const lists = Object.fromEntries(Object.entries(feedSpecs("pro.plus")).map(([kind, specs]) => [kind, {
    names: ["fixture.example"], sources: specs.map(spec => ({...spec, updated_at: now})),
  }]));
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {
    source: {...spec, fetched_at: now}, text: "||tracker.example^\n",
  }]));
  filters.easyprivacy.source.fetched_at = now - 86401;
  try {
    for (const name of ["chrome", "firefox"]) {
      fs.mkdirSync(path.join(out, name));
      fs.writeFileSync(path.join(out, name, "last-good"), "retained");
    }
    assert.throws(() => build({out, lists, filters, requireFresh: true}), /fresh.*easyprivacy/i);
    for (const name of ["chrome", "firefox"]) {
      assert.equal(fs.readFileSync(path.join(out, name, "last-good"), "utf8"), "retained");
    }
  } finally { fs.rmSync(out, {recursive: true, force: true}); }
});

test("read-only freshness check evaluates expired clocks and rejects mixed build arguments", async () => {
  const {buildCoverage, feedSpecs, FILTER_LISTS} = await load(), dir = temp();
  const script = path.resolve(__dirname, "../../scripts/build-browser.mjs");
  const now = Math.floor(Date.now() / 1000);
  const lists = Object.fromEntries(Object.entries(feedSpecs("pro.plus")).map(([kind, specs]) => [kind, {
    sources: specs.map(spec => ({id: spec.id, updated_at: now})),
  }]));
  const filters = Object.fromEntries(FILTER_LISTS.map(spec => [spec.id, {source: {fetched_at: now}}]));
  const coverage = buildCoverage(lists, filters);
  const check = (...args) => spawnSync(process.execPath, [script, "--check-freshness", dir, ...args], {encoding: "utf8"});
  const file = path.join(dir, "rules", "build.json");
  try {
    fs.mkdirSync(path.dirname(file));
    fs.writeFileSync(file, JSON.stringify({coverage}));
    assert.equal(check().status, 0);
    coverage.sourceDates.find(entry => entry.id === "easyprivacy").retrievedAt -= 86401;
    const stale = JSON.stringify({coverage});
    fs.writeFileSync(file, stale);
    const result = check();
    assert.equal(result.status, 1);
    assert.deepEqual(JSON.parse(result.stdout).stale, ["easyprivacy"]);
    assert.equal(check("--out", dir).status, 1);
    assert.equal(fs.readFileSync(file, "utf8"), stale);
    assert.deepEqual(fs.readdirSync(dir), ["rules"]);
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});
