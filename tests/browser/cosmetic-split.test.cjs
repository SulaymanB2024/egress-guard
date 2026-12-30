"use strict";
// Pages get the generic rules and exceptions; the worker keeps the site-scoped rules and sends a page its site's.
// What a page ends up applying must be exactly what it applied when it held all the data.
const test = require("node:test");
const assert = require("node:assert/strict");
const compiler = require("../../scripts/lib/cosmetic-compiler.cjs");
const C = require("../../browser/core/cosmetic.js");
require("../../browser/worker/imported-cosmetic.js");
const W = globalThis.EGWorkerImportedCosmetic;

const LINES = [
  "##.ad-card", "##.global-ad", "#@#.global-ad", "publisher.example#@#.ad-card", "##.unsupported > .child", "###top-banner", "##.promo",
  "publisher.example##.specific-ad", "publisher.example##.ad-shell:has(> .ad-marker)", "google.*,~accounts.google.*##.ad-card", "news.example##.sponsor",
  "@@||publisher.example/private*$generichide", "@@||publisher.example/account^$elemhide", "@@||news.example/live^$specifichide",
  ...Array.from({length: 300}, (_, i) => `site${i % 40}.example##.scoped-${i}`), ...Array.from({length: 300}, (_, i) => `##.generic-${i}`),
];
const PAGES = [
  "https://publisher.example/", "https://publisher.example/private/settings", "https://publisher.example/account/home", "https://www.publisher.example/a",
  "https://www.google.co.uk/search?q=x", "https://accounts.google.co.uk/", "https://news.example/", "https://news.example/live/1", "https://site7.example/",
  "https://sub.site12.example/x", "https://elsewhere.example/", "https://safe.example/",
];

function before(full, href) {
  const host = new URL(href).hostname;
  const index = C.genericIndex(host, href, full);
  return {index, scoped: C.scopedRules(host, full, 200, href, index.policy)};
}
function after(split, href) {
  const host = new URL(href).hostname;
  const index = C.genericIndex(host, href, split.page);
  const fromWorker = C.hostScopedRules(host, split.worker);
  return {index, scoped: index.policy.scoped ? fromWorker : []};
}
const view = ({index, scoped}) => ({
  rules: [...index.rules.values()].map((r) => [r.id, r.selector]), ids: [...index.ids].map(([k, r]) => [k, r.id]), classes: [...index.classes].map(([k, r]) => [k, r.id]),
  policy: {...index.policy, excepted: [...index.policy.excepted]}, scoped,
});

for (const [name, lines] of [["unscoped generic rules (text form)", LINES], ["a scoped generic rule (object form)", [...LINES, "~safe.example##.promo-card"]]]) {
  test(`the split gives every page the same rules as the whole data: ${name}`, () => {
    const full = compiler.compileCosmetics([lines.join("\n")]);
    const split = compiler.splitForPage(full);
    assert.equal(split.page.genericRules.length, name.includes("text form") ? 0 : 1);
    assert.deepEqual(split.page.rules, []);
    assert.equal(split.worker.rules.length, full.rules.length);
    let scopedSeen = 0, genericSeen = 0;
    for (const href of PAGES) {
      const a = view(before(full, href)), b = view(after(split, href));
      assert.deepEqual(b, a, href);
      scopedSeen += a.scoped.length; genericSeen += a.rules.length;
    }
    assert.ok(scopedSeen > 10 && genericSeen > 1000, `${scopedSeen} scoped, ${genericSeen} generic`);
  });
}

test("the page's copy is a fraction of the whole", () => {
  const full = compiler.compileCosmetics([LINES.join("\n")]);
  const split = compiler.splitForPage(full);
  assert.ok(JSON.stringify(split.page).length < JSON.stringify(full).length * 0.6);
});

test("the worker reads the scoped rules once, answers per host and retries an unreadable file", async () => {
  const full = compiler.compileCosmetics([LINES.join("\n")]);
  const {worker} = compiler.splitForPage(full);
  let reads = 0, fail = true;
  const chrome = {runtime: {getURL: (p) => `chrome-extension://x/${p}`}};
  const fetch = async (url) => { reads++; assert.equal(url, `chrome-extension://x/${W.FILE}`); if (fail) throw new Error("gone"); return {json: async () => JSON.parse(JSON.stringify(worker))}; };
  const m = W.create({chrome, cosmetic: C, fetch});
  assert.equal(await m.forHost("publisher.example"), null);
  fail = false;
  const rules = await m.forHost("publisher.example");
  assert.deepEqual(rules, C.hostScopedRules("publisher.example", worker));
  assert.ok(rules.length >= 2);
  assert.deepEqual(await m.forHost("site3.example"), C.hostScopedRules("site3.example", worker));
  assert.equal(await m.forHost("publisher.example"), rules, "a host's answer is kept");
  assert.equal(reads, 2, "one failed read, then one read for every host");
  for (let i = 0; i < W.MAX_HOSTS + 5; i++) await m.forHost(`h${i}.example`);
  assert.equal(reads, 2);
});

test("a page applies the scoped rules the worker sends, unless its own address turns them off", async () => {
  const H = require("./support/content-harness.cjs");
  const full = compiler.compileCosmetics(["publisher.example##.specific-ad\n@@||publisher.example/account^$elemhide\n##.generic-ad"]);
  const split = compiler.splitForPage(full);
  const scoped = C.hostScopedRules("publisher.example", split.worker);
  assert.equal(scoped.length, 1);
  const markup = '<div id="s" class="specific-ad">Ad</div><div id="g" class="generic-ad">Ad</div>';
  const open = (more) => H.content({generic: true, semantic: false, data: split.page, markup, ...more});
  const page = await open({scoped});
  assert.deepEqual([page.hidden("s"), page.hidden("g")], [true, true]);
  assert.equal(page.api.status().imported.scopedRules, 1);
  const account = await open({scoped, href: "https://publisher.example/account/settings"});
  assert.deepEqual([account.hidden("s"), account.hidden("g")], [false, false], "the page's $elemhide exception still applies");
  const older = await open({});
  assert.deepEqual([older.hidden("s"), older.hidden("g")], [false, true], "without the worker's list the page has no scoped rules");
  const whole = await open({data: full});
  assert.deepEqual([whole.hidden("s"), whole.hidden("g")], [true, true], "a page given the whole data still finds them itself");
});
