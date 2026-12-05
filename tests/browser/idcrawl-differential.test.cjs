"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const D = () => import("../../learn/idcrawl/differential.mjs");
const C = () => import("../../learn/idcrawl/crawl.mjs");
const request = (value, extra = {}) => ({url: `https://receiver.example/collect/private-name?uid=${value}&constant=baseline`,
  method: "POST", type: "XHR", headers: {Cookie: `id=${value}`, "X-Visitor": value}, headersObserved: true,
  body: JSON.stringify({nested: {client: value}, static: "fixed"}), responded: true, status: 200, ...extra});

function triplet(run, publisher, a1, a2, b1, page = 0) {
  for (const [arm, reqs] of [["A1", a1], ["A2", a2], ["B1", b1]]) {
    if (reqs) run.recordPage(arm, {publisher, page, requests: reqs});
  }
}

test("strict HMAC equality on query, actual cookie/header and nested POST leaves; first-party is included; no values or hashes exported", async () => {
  const {createDifferentialRun} = await D();
  const run = createDifferentialRun({describe: (v) => ({f: [v.length], heur: true, unsafe: v})});
  const one = "synthetic-profile-secret-A", two = "synthetic-profile-secret-B";
  triplet(run, "receiver.example", [request(one)], [request(one)], [request(two)]);
  const out = run.finish(), shapes = out.candidates;
  assert.equal(out.qualifiedPages, 1);
  assert.deepEqual(shapes.map((r) => `${r.surface}:${r.key}`).sort(), ["body:nested.client", "cookie:id", "header:x-visitor", "query:uid"]);
  assert.ok(shapes.every((r) => r.firstParty === 1 && r.thirdParty === 0 && r.responseObserved === 1 && r.shadowOnly));
  const json = JSON.stringify(out);
  for (const forbidden of [one, two, "private-name", '"digest"', '"keyId"', '"unsafe"', '"endpoint"']) assert.ok(!json.includes(forbidden), forbidden);
  assert.throws(() => run.finish(), /closed/);
});

test("missing B1/field, constant, changing token, different exact sibling paths and refused response never lend evidence", async () => {
  const {createDifferentialRun} = await D();
  const run = createDifferentialRun();
  const r = (v, p = "collect", status = 200) => ({url: `https://receiver.example/${p}?uid=${v}`, responded: true, status, type: "Image"});
  triplet(run, "site-a.example", [r("A")], [r("A")], null);
  triplet(run, "site-b.example", [r("A")], [r("A")], [r("A")]);
  triplet(run, "site-c.example", [r("A")], [r("B")], [r("C")]);
  triplet(run, "site-d.example", [r("A", "collect")], [r("A", "events")], [r("B", "events")]);
  triplet(run, "site-e.example", [r("A")], [r("A")], [r("B", "collect", 403)]);
  assert.deepEqual(run.finish().candidates, []);
});

test("same HMAC must cross at least five unrelated publishers in one run: per-site distinct identifiers and cached/attempted arms do not qualify", async () => {
  const {createDifferentialRun} = await D();
  const run = createDifferentialRun({sameEntity: (a, b) => a === b || [a, b].every((v) => v.startsWith("related-"))});
  for (const pub of ["related-one.example", "related-two.example", "a.example", "b.example", "c.example", "d.example"]) {
    triplet(run, pub, [request("same-private-A")], [request("same-private-A")], [request("different-private-B")]);
  }
  const out = run.finish();
  assert.ok(out.candidates.every((x) => x.crossSiteDay && x.maxUnrelatedSharedPublishers === 5));
  const other = createDifferentialRun();
  for (let i = 0; i < 6; i++) triplet(other, `site-${i}.example`, [request(`A-${i}`)], [request(`A-${i}`)], [request(`B-${i}`)]);
  assert.ok(other.finish().candidates.every((x) => x.maxUnrelatedSharedPublishers === 1 && !x.crossSiteDay));
  const cached = createDifferentialRun();
  for (let i = 0; i < 5; i++) triplet(cached, `site-${i}.example`, [request("A")], [request("A", {cached: true})], [request("B")]);
  assert.ok(cached.finish().candidates.every((x) => x.responseObserved === 0 && x.attemptOnly === 5 && !x.crossSiteDay));
});

test("structural path and bounded name/leaf controls leak no free-text paths or raw dynamic keys", async () => {
  const {createDifferentialRun, structuralPath, MAX_FIELDS} = await D();
  assert.equal(structuralPath("/api/123/abcdef012345/7ca8e387-078c-40c0-9841-f8d001bf338b/Alice"), "/{word}/{num}/{hex}/{uuid}/{other}");
  const run = createDifferentialRun();
  const r = run.sealRequest({url: "https://receiver.example/api?alice%40example.test=x&uid=long-secret", body: JSON.stringify({"long_private_1234567": "x", client: "secret"})});
  assert.ok(r.fields.every((f) => ["uid", "client"].includes(f.name)));
  const many = run.sealRequest({url: `https://receiver.example/?${Array.from({length: 200}, (_, i) => `k${i}=test`).join("&")}`});
  assert.ok(many.fields.length <= MAX_FIELDS);
});

test("CDP POST retrieval and ordered actual headers stay on their exact redirect hop; missing extra is not grafted", async () => {
  const {createDifferentialRun} = await D(), {captureRequests, joinExtra} = await C();
  const run = createDifferentialRun();
  const hooks = new Map(), calls = [];
  const collector = captureRequests({cdp: async (name, args) => { calls.push([name, args.requestId]); return {postData: 'nested=synthetic-post-value'}; },
    on: (event, fn) => hooks.set(event, fn), differential: run, pageSession: "top", mainFrame: "frame"});
  collector.start();
  hooks.get("Network.requestWillBeSentExtraInfo")({requestId: "1", headers: {Cookie: "id=actual-cookie"}}, "top");
  hooks.get("Network.requestWillBeSent")({requestId: "1", frameId: "frame", type: "XHR", request: {url: "https://receiver.example/collect", method: "POST", hasPostData: true,
    headers: {"Content-Type": "application/x-www-form-urlencoded", Cookie: "id=provisional"}}}, "top");
  hooks.get("Network.responseReceived")({requestId: "1", response: {status: 200, headers: {}}, hasExtraInfo: true}, "top");
  const result = await collector.finish();
  assert.ok(calls.some(([name, id]) => name === "Network.getRequestPostData" && id === "1"));
  assert.deepEqual(result.requests[0].fields.map((f) => f.name).sort(), ["id", "nested"]);
  assert.equal(result.requests[0].fields.find((f) => f.name === "id").receiptEligible, true);
  assert.ok(!JSON.stringify(result).includes("synthetic-post-value"));
  const chain = {hops: [{wantsExtra: false}, {wantsExtra: true}, {wantsExtra: null}, {wantsExtra: true}], extras: [["one"], ["ambiguous"]]};
  joinExtra(chain);
  assert.equal(chain.hops[0].extra, undefined); assert.deepEqual(chain.hops[1].extra, ["one"]); assert.equal(chain.hops[3].extra, undefined);
});

test("page hygiene fails closed on refusal, challenge, network or timeout", async () => {
  const {pageStatus} = await C();
  const base = {main: {status: 200, responded: true}, loaded: true, check: {ready: true, host: "site.example"}, expectedSite: "site.example"};
  assert.equal(pageStatus(base), "ok");
  for (const status of [402, 403, 429]) assert.equal(pageStatus({...base, main: {status, responded: true}}), `http_${status}`);
  assert.equal(pageStatus({...base, check: {...base.check, challenge: true}}), "challenge");
  assert.equal(pageStatus({...base, navigationError: "net::ERR_INTERNET_DISCONNECTED"}), "network_unavailable");
  assert.equal(pageStatus({...base, loaded: false}), "timeout_or_failed");
});
