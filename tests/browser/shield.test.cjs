"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const Shield = require("../../browser/core/shield.js");

const real = {
  userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
  viewport: {width: 1437, height: 812},
  uaData: {brands: [{brand: "Google Chrome", version: "158"}, {brand: "Chromium", version: "158"}, {brand: "Not.A/Brand", version: "99"}],
    platform: "macOS", platformVersion: "27.2.1", architecture: "arm", bitness: "64", model: "", fullVersionList: []},
};

test("client hints keep only major versions, and stay true to the brands, architecture and bitness Chrome reports", () => {
  const m = Shield.uaMetadata(real.uaData);
  assert.equal(m.fullVersion, "158.0.0.0");
  assert.equal(m.platformVersion, "27.0.0");
  assert.equal(m.architecture, "arm");
  assert.equal(m.model, "");
  assert.deepEqual(m.fullVersionList.map((b) => b.version), ["158.0.0.0", "158.0.0.0", "99.0.0.0"]);
  assert.deepEqual(m.brands, real.uaData.brands);
});

test("the viewport is letterboxed to 200 by 100 steps, inside the common screen", () => {
  assert.deepEqual(Shield.letterbox({width: 1437, height: 812}), {width: 1400, height: 800});
  assert.deepEqual(Shield.letterbox({width: 2560, height: 1400}), {width: 1440, height: 900});
  assert.deepEqual(Shield.letterbox({width: 150, height: 60}), {width: 200, height: 100});
});

test("the plan sets the persona natively on the page and the user agent in workers", () => {
  const {page, worker} = Shield.plan(real);
  const byName = Object.fromEntries(page);
  assert.equal(byName["Emulation.setUserAgentOverride"].userAgent, real.userAgent, "the user agent string is Chrome's own");
  assert.equal(byName["Emulation.setUserAgentOverride"].acceptLanguage, undefined, "Accept-Language stays Chrome's own");
  assert.equal(byName["Emulation.setHardwareConcurrencyOverride"], undefined, "the CPU count is drawn per site");
  assert.equal(byName["Emulation.setDeviceMetricsOverride"], undefined, "screen and viewport are drawn per site");
  assert.deepEqual(worker.map(([m]) => m), ["Network.setUserAgentOverride"]);
  assert.deepEqual(worker[0][1], byName["Emulation.setUserAgentOverride"], "workers tell the same story as the page");
});

test("each site sees an Apple-silicon CPU count, drawn per site and session, and its frames and workers see the same", () => {
  const counts = new Set(Shield.MAC_CORES.map((c) => c.value));
  const a = Shield.cores("news.example", "s1");
  assert.ok(counts.has(a));
  assert.equal(a, Shield.cores("news.example", "s1"), "one site, one session: one count");
  const site = Shield.forSite("news.example", "s1", real);
  const frames = Shield.forFrames("news.example", "s1");
  assert.deepEqual(site.find(([m]) => m === "Emulation.setHardwareConcurrencyOverride"), frames[0], "the page and its workers agree");
  assert.deepEqual(frames, [["Emulation.setHardwareConcurrencyOverride", {hardwareConcurrency: a}]]);
  const seen = new Map();
  for (let i = 0; i < 2000; i++) { const v = Shield.cores(`site${i}.example`, "s1"); seen.set(v, (seen.get(v) || 0) + 1); }
  assert.deepEqual([...seen.keys()].sort((x, y) => x - y), [...counts].sort((x, y) => x - y), "every count is drawn");
  assert.ok(seen.get(8) > seen.get(14), "the common count is drawn most");
  let differ = 0;
  for (let i = 0; i < 200; i++) if (Shield.cores(`site${i}.example`, "s1") !== Shield.cores(`site${i}.example`, "s2")) differ++;
  assert.ok(differ > 100, `a new session redraws: ${differ} of 200 sites changed count`);
});

test("storage quota is drawn per site and per session from the plausible band", () => {
  const q = (origin, site, seed) => Shield.forOrigin(origin, site, seed)[0][1].quotaSize;
  const a = q("https://news.example", "news.example", "s1");
  assert.equal(a, q("https://www.news.example", "news.example", "s1"), "one site, one session: one value");
  assert.notEqual(a, q("https://shop.example", "shop.example", "s1"), "another site: another value");
  assert.notEqual(a, q("https://news.example", "news.example", "s2"), "another session: another value");
  for (let i = 0; i < 200; i++) {
    const v = q("https://x.example", `site${i}.example`, "s1");
    assert.ok(v >= Shield.QUOTA.min && v < Shield.QUOTA.max && v % Shield.QUOTA.grain === 0);
  }
});

test("each site sees a real Mac screen and a viewport a few pixels inside the window, drawn per site and session", () => {
  const metrics = (site, seed) => Shield.forSite(site, seed, real)[0][1];
  const a = metrics("news.example", "s1");
  assert.deepEqual(a, metrics("news.example", "s1"), "the same site in one session sees one machine");
  assert.ok(Shield.MAC_SCREENS.some((x) => x.width === a.screenWidth && x.height === a.screenHeight));
  assert.ok(a.width <= Math.min(real.viewport.width, a.screenWidth) && a.width > Math.min(real.viewport.width, a.screenWidth) - Shield.MARGIN.width);
  assert.ok(a.height <= a.screenHeight - Shield.MENU_BAR);
  const seen = new Set();
  for (let i = 0; i < 40; i++) { const m = metrics(`site${i}.example`, "s1"); seen.add(`${m.screenWidth}x${m.screenHeight} ${m.width}x${m.height}`); }
  assert.ok(seen.size >= 35, `forty sites, ${seen.size} distinct machines`);
});
