"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const source = fs.readFileSync(require.resolve("../../browser/page-youtube.js"), "utf8");

function page() {
  class Response { constructor(body) { this.body = body; } json() { return Promise.resolve(JSON.parse(this.body)); } }
  const scope = vm.createContext({Promise, Proxy, Reflect, Object, Array, Set, JSON: {parse: JSON.parse, stringify: JSON.stringify}, Response});
  scope.window = scope;
  vm.runInContext(source, scope);
  return scope;
}

const player = () => ({responseContext: {}, playabilityStatus: {status: "OK"}, videoDetails: {videoId: "v"},
  adPlacements: [{adPlacementRenderer: {}}], playerAds: [{}], adSlots: [{}], adBreakHeartbeatParams: "keep",
  streamingData: {formats: [1]}, auxiliaryUi: {messageRenderers: {enforcementMessageViewModel: {}, other: 1}}});

test("player responses lose their ads and the ad-blocker message, and keep the stream and heartbeat", () => {
  const w = page();
  const out = w.JSON.parse(JSON.stringify(player()));
  for (const key of ["adPlacements", "playerAds", "adSlots"]) assert.equal(key in out, false, key);
  assert.equal(out.adBreakHeartbeatParams, "keep");
  assert.deepEqual(out.streamingData, {formats: [1]});
  assert.deepEqual(out.auxiliaryUi.messageRenderers, {other: 1});
  // Inside a /next or browse reply, and in the inline global.
  const nested = w.JSON.parse(JSON.stringify({responseContext: {}, playerResponse: player()}));
  assert.equal("adPlacements" in nested.playerResponse, false);
  w.ytInitialPlayerResponse = player();
  assert.equal("playerAds" in w.ytInitialPlayerResponse, false);
});

test("feed and search ad items leave their arrays; everything else stays in order", () => {
  const w = page();
  const data = {responseContext: {}, contents: [
    {richItemRenderer: {content: {videoRenderer: {videoId: "a"}}}},
    {richItemRenderer: {content: {adSlotRenderer: {}}}},
    {adSlotRenderer: {}},
    {videoRenderer: {videoId: "b"}},
    {reelItemRenderer: {}, command: {reelWatchEndpoint: {adClientParams: {}}}},
    {engagementPanelSectionListRenderer: {targetId: "engagement-panel-ads"}},
    {searchPyvRenderer: {}},
    {itemSectionRenderer: {contents: [{promotedSparklesWebRenderer: {}}, {videoRenderer: {videoId: "c"}}]}},
  ], masthead: {videoMastheadAdV3Renderer: {}}};
  w.ytInitialData = data;
  const got = w.ytInitialData;
  assert.deepEqual(got.contents.map((x) => Object.keys(x)[0]), ["richItemRenderer", "videoRenderer", "itemSectionRenderer"]);
  assert.deepEqual(got.contents[2].itemSectionRenderer.contents, [{videoRenderer: {videoId: "c"}}]);
  assert.equal("masthead" in got, false);
});

test("anything that is not a YouTube reply is returned untouched", () => {
  const w = page();
  const text = JSON.stringify({adPlacements: [1], contents: [{adSlotRenderer: {}}]});
  assert.deepEqual(w.JSON.parse(text), JSON.parse(text));
  assert.deepEqual(w.JSON.parse("[1,2]"), [1, 2]);
  assert.equal(w.JSON.parse("3"), 3);
});

test("fetch replies read with Response.json are cleaned too", async () => {
  const w = page();
  const out = await new w.Response(JSON.stringify(player())).json();
  assert.equal("adSlots" in out, false);
  assert.equal(out.adBreakHeartbeatParams, "keep");
});

test("a page that already defined the global keeps it, cleaned", () => {
  const scope = vm.createContext({Promise, Proxy, Reflect, Object, Array, Set, JSON: {parse: JSON.parse, stringify: JSON.stringify}});
  scope.window = scope;
  scope.ytInitialPlayerResponse = player();
  vm.runInContext(source, scope);
  assert.equal("adPlacements" in scope.ytInitialPlayerResponse, false);
});
