"use strict";
// The learned identifier detector (browser/core/id-model.js) and the differential crawl that labels its training data
// (learn/idcrawl/crawl.mjs).
const test = require("node:test");
const assert = require("node:assert/strict");
const M = require("../../browser/core/id-model.js");

test("features: one number per name, in order, finite", () => {
  for (const [v, n, s] of [["a3f9c1e04b7d", "uid", "query"], ["", "", "body"], ["Roboto:wght@400;700", "family", "query"], ["x".repeat(900), "k", "cookie"]]) {
    const x = M.features(v, n, s);
    assert.equal(x.length, M.FEATURES.length);
    assert.ok(x.every(Number.isFinite), `${v.slice(0, 20)} ${x}`);
  }
});

test("features: value shapes and key-name groups", () => {
  const f = (v, n = "", s = "query") => Object.fromEntries(M.FEATURES.map((name, i) => [name, M.features(v, n, s)[i]]));
  assert.equal(f("0f8fad5b-d9cb-469f-a165-70867728950e").uuid, 1);
  assert.equal(f("d41d8cd98f00b204e9800998ecf8427e").hashlen, 1);
  assert.equal(f(String(Math.floor(Date.now() / 1000))).timestamp, 1);
  assert.equal(f("1234567890").timestamp, 0);
  assert.equal(f("GA1.2.1234567890.1733340000").gastyle, 1);
  assert.equal(f("x", "visitorId").name_id, 1);
  assert.equal(f("x", "jsonp_callback").name_code, 1);
  assert.equal(f("x", "imageWidth").name_size, 1);
  assert.equal(f("x", "").name_empty, 1);
  assert.equal(f("x", "", "cookie").surface_cookie, 1);
  assert.deepEqual(M.tokens("deviceInfo.player_mediaEngine"), ["device", "info", "player", "media", "engine"]);
});

test("score: null without a model; a model's dot product and threshold otherwise", () => {
  assert.equal(M.score("a3f9c1e04b7d", "uid"), M.MODEL ? M.score("a3f9c1e04b7d", "uid") : null);
  const n = M.FEATURES.length, idIdx = M.FEATURES.indexOf("name_id");
  const model = {bias: -1, threshold: 0.5, mean: new Array(n).fill(0), scale: new Array(n).fill(1),
    weights: M.FEATURES.map((_, i) => (i === idIdx ? 4 : 0))};
  assert.ok(M.score("abcdefgh12", "uid", "query", model) > 0.9);
  assert.ok(M.score("abcdefgh12", "width", "query", model) < 0.5);
  assert.equal(M.isIdentifier("abcdefgh12", "uid", "query", model), true);
  assert.equal(M.isIdentifier("abcdefgh12", "width", "query", model), false);
});

test("score: key-name words add their weight; thresholds can differ by surface", () => {
  const n = M.FEATURES.length;
  const model = {bias: -1, mean: new Array(n).fill(0), scale: new Array(n).fill(1), weights: new Array(n).fill(0),
    vocab: {visitor: 3, width: -2}, threshold: {query: 0.5, cookie: 0.95}};
  assert.deepEqual(M.nameTokens("visitorId_visitor2_42"), ["visitor", "id", "visitor2"]);
  assert.ok(M.score("abcdefgh12", "visitorId", "query", model) > 0.8);
  assert.ok(M.score("abcdefgh12", "imageWidth", "query", model) < 0.1);
  assert.equal(M.isIdentifier("abcdefgh12", "visitorId", "query", model), true);
  assert.equal(M.isIdentifier("abcdefgh12", "visitorId", "cookie", model), false);
  assert.equal(M.thresholdFor(model, "body"), 0.5);
  assert.equal(M.thresholdFor({threshold: 0.7}, "cookie"), 0.7);
  // A surface whose threshold is null keeps the hand rules: the model gives no verdict there.
  const ruled = {...model, threshold: {query: 0.5, cookie: null}};
  assert.equal(M.isIdentifier("abcdefgh12", "visitorId", "cookie", ruled), null);
  assert.equal(M.isIdentifier("abcdefgh12", "visitorId", "body", ruled), true);
  const L = require("../../browser/core/learner.js");
  assert.equal(L.identifies("Roboto:wght@400;700", "family", "cookie", ruled), L.identifies("Roboto:wght@400;700", "family", "cookie", null));
  assert.equal(L.identifies("a3f9c1e04b7d9e2f", "imageWidth", "query", ruled), false);
});

test("crawl: chooses only safe same-site content links", async () => {
  const C = await import("../../learn/idcrawl/crawl.mjs");
  const links = ["https://www.example.com/", "https://other.example/news/a-long-article-title", "https://www.example.com/account/sign-in",
    "https://www.example.com/cart", "https://shop.example.com/news", "https://www.example.com/news/2026/12/a-long-article-title"];
  assert.equal(C.pickInner(links, "https://www.example.com/"), links[5]);
  assert.equal(C.pickInner(links.slice(0, 5), "https://www.example.com/"), links[4]);
  assert.equal(C.pickInner(["https://www.example.com/news?private=value"], "https://www.example.com/"), null);
});
