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

test("crawl: tokens from query, cookie and body; short values skipped; never more than the cap", async () => {
  const C = await import("../../learn/idcrawl/crawl.mjs");
  const t = C.tokensOf({url: "https://t.example/c?uid=a3f9c1e04b7d&w=300&cb=1", cookie: "sid=Zx81kP0qL2mN7rT4; a=b",
    body: JSON.stringify({user: {id: "0f8fad5b-d9cb-469f"}, n: 1733340000123, list: ["Roboto:wght@400"]})});
  const got = t.map((x) => `${x.surface} ${x.key}`);
  assert.deepEqual(got, ["query uid", "cookie sid", "body user.id", "body n", "body list[]"]);
  const many = C.tokensOf({url: `https://t.example/?${Array.from({length: 300}, (_, i) => `k${i}=value${i}xyz`).join("&")}`});
  assert.ok(many.length <= 120);
  assert.deepEqual(C.tokensOf({url: "https://t.example/?a=1", body: "k=" + "v".repeat(70000)}), []);
});

test("crawl: similarity is 1 for equal strings and low for two random ids", async () => {
  const C = await import("../../learn/idcrawl/crawl.mjs");
  assert.equal(C.similarity("abc", "abc"), 1);
  assert.ok(C.similarity("0f8fad5b-d9cb-469f-a165-70867728950e", "7c9e6679-7425-40de-944b-e07fc1f90ae7") < C.SIMILAR);
  assert.ok(C.similarity("build-2026.12.04-r1", "build-2026.12.04-r2") > C.SIMILAR);
});

test("crawl: labels by behaviour across a revisit and a second profile", async () => {
  const C = await import("../../learn/idcrawl/crawl.mjs");
  const store = (entries) => {
    const obs = new Map(), reach = new Map();
    for (const [k, values, party = "t.example", site = "https://a.example/"] of entries) {
      obs.set(k, {site, page: 0, host: party, party, third: true, type: "Image", surface: "query", key: k, values: new Set(values)});
      for (const v of values) { const w = `${party}\u0001${v}`; if (!reach.has(w)) reach.set(w, new Set()); reach.get(w).add(site); }
    }
    return {obs, reach};
  };
  const a1 = store([["uid", ["A-id-7Kq9Zp2LmN4"]], ["family", ["Roboto:wght@400"]], ["nonce", ["n-1111111111"]], ["gone", ["g-xyzxyzxyz"]],
    ["near", ["build-2026.12.04-r1"]], ["once", ["o-abcabcabc"]]]);
  a1.reach.get("t.example\u0001A-id-7Kq9Zp2LmN4").add("https://b.example/");
  const a2 = store([["uid", ["A-id-7Kq9Zp2LmN4"]], ["family", ["Roboto:wght@400"]], ["nonce", ["n-2222222222"]], ["near", ["build-2026.12.04-r1"]],
    ["once", ["o-abcabcabc"]]]);
  const b1 = store([["uid", ["B-id-x81kP0qL2mN"]], ["family", ["Roboto:wght@400"]], ["nonce", ["n-3333333333"]], ["near", ["build-2026.12.04-r2"]]]);
  const kinds = Object.fromEntries(C.label(a1, a2, b1).map((r) => [r.o.key, `${r.kind}${r.shared ? "+shared" : ""}`]));
  assert.deepEqual(kinds, {uid: "persistent+shared", family: "constant", nonce: "ephemeral", gone: "unlabelled", near: "near", once: "unlabelled"});
});

test("crawl: the inner page is a same-site content link, not sign-in, cart or the page itself", async () => {
  const C = await import("../../learn/idcrawl/crawl.mjs");
  const links = ["https://www.example.com/", "https://other.example/news/a-long-article-title", "https://www.example.com/account/sign-in",
    "https://www.example.com/cart", "https://shop.example.com/news", "https://www.example.com/news/2026/12/a-long-article-title"];
  assert.equal(C.pickInner(links, "https://www.example.com/"), "https://www.example.com/news/2026/12/a-long-article-title");
  assert.equal(C.pickInner(links.slice(0, 5), "https://www.example.com/"), "https://shop.example.com/news");
  assert.equal(C.pickInner([], "https://www.example.com/"), null);
});

test("crawl: request shapes keep the starred path and key names, never values", async () => {
  const C = await import("../../learn/idcrawl/crawl.mjs");
  const s = C.shapeOf({url: "https://x.example/g/collect/a8f9d0c1e2b3?v=2&tid=G-1&cid=1.2&v=3", body: JSON.stringify({b: 1, a: {c: "secret-value-123"}})});
  assert.deepEqual(s, {path: "/g/collect/*", keys: ["cid", "tid", "v"], bodyKeys: ["a", "b"]});
  assert.ok(!JSON.stringify(s).includes("secret"));
  assert.deepEqual(C.shapeOf({url: "https://x.example/p", body: "z=1&y=2"}).bodyKeys, ["y", "z"]);
});
