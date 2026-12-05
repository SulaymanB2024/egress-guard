const assert = require("node:assert/strict");
const {test} = require("node:test");
const crypto = require("node:crypto");
const h = require("../../browser/core/webrequest-hmac.js");
const wr = require("../../browser/core/webrequest.js");

// Synthetic test secrets and identifiers are generated locally, never read
// from a browser or a user profile. The only observable engine result is a
// synchronous cancellation or no additional decision.
const key = Buffer.alloc(32, 0x31);
const keyHex = key.toString("hex");
const endpoint = "https://body.managed.test/report";
const path = ["envelope", "lab_id"];
const marker = "synthetic-test-opaque-marker";
const expected = (where, leafPath, value) => crypto.createHmac("sha256", key)
  .update(JSON.stringify(["EG-WR-LAB-leaf-v1", where, leafPath, value])).digest("hex");
const raw = value => {
  const bytes = new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value));
  return {raw: [{bytes: bytes.buffer}]};
};
const bodyEntry = {kind: "body", host: "body.managed.test", path: "/report", method: "POST", type: "xmlhttprequest",
  leafPath: path, digest: expected(endpoint, path, marker)};
const preEntry = {kind: "pre", host: "pre.managed.test", path: "/block.js", method: "GET", type: "script"};
const lateEntry = {kind: "admittedLate", host: "late.managed.test", path: "/known.js", method: "GET", type: "script"};
const engine = (entries = [preEntry, lateEntry, bodyEntry]) => wr.compile({entries, fixtureKey: keyHex});
const request = (body, extra = {}) => ({url: endpoint, method: "POST", type: "xmlhttprequest", requestBody: body, ...extra});

test("bounded synchronous SHA-256 and HMAC match Node across padding boundaries and UTF-8", () => {
  for (const n of [0, 1, 32, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 8192]) {
    const input = crypto.randomBytes(n);
    assert.equal(Buffer.from(h.sha256(input)).toString("hex"), crypto.createHash("sha256").update(input).digest("hex"));
    assert.equal(Buffer.from(h.hmac(key, input)).toString("hex"), crypto.createHmac("sha256", key).update(input).digest("hex"));
  }
  assert.equal(h.leafDigest(key, endpoint, path, "å雪😀"), expected(endpoint, path, "å雪😀"));
  assert.notEqual(h.leafDigest(key, endpoint, ["other", "lab_id"], marker), expected(endpoint, path, marker));
  assert.notEqual(h.leafDigest(key, endpoint + "2", path, marker), expected(endpoint, path, marker));
  assert.throws(() => h.hmac(Buffer.alloc(0), new Uint8Array()), /invalid/);
});

test("known exact pre-request decisions are synchronous, and only the admitted late endpoint moves early", () => {
  const e = engine();
  const visit = (url, type = "script", method = "GET") => e.preRequest({url, type, method});
  assert.deepEqual(visit("https://pre.managed.test/block.js?marker=synthetic"), {cancel: true});
  assert.deepEqual(visit("https://late.managed.test/known.js"), {cancel: true});
  for (const u of ["https://late.managed.test/unknown.js", "https://late.managed.test/ordinary.js",
    "https://pre.managed.test/block.js/extra", "https://not-pre.managed.test/block.js", "https://a.pre.managed.test/block.js",
    "http://pre.managed.test/block.js", "https://pre.managed.test:444/block.js", "https://x@pre.managed.test/block.js"]) {
    assert.equal(visit(u), undefined);
  }
  assert.equal(visit("https://pre.managed.test/block.js", "main_frame"), undefined);
  assert.equal(visit("https://pre.managed.test/block.js", "script", "POST"), undefined);
  assert.equal(e.counts().pre, 1); assert.equal(e.counts().admittedLate, 1);
});

test("JSON leaf HMAC: same endpoint+key+value only; no body hashes/values in observable state", () => {
  const e = engine();
  assert.deepEqual(e.bodyRequest(request(raw({envelope: {lab_id: marker}}))), {cancel: true});
  const bytes = new TextEncoder().encode(JSON.stringify({envelope: {lab_id: marker}}));
  assert.deepEqual(e.bodyRequest(request({raw: [{bytes: bytes.slice(0, 9).buffer}, {bytes: bytes.slice(9).buffer}]})), {cancel: true});
  for (const body of [
    {envelope: {lab_id: marker + "-other"}},
    {outside: {lab_id: marker}},
    {envelope: {other_id: marker}},
    {envelope: {lab_id: [marker]}},
    {envelope: {lab_id: 123}},
    {envelope: {lab_id: {value: marker}}},
    {envelope: {lab_id: "x".repeat(257)}},
  ]) assert.equal(e.bodyRequest(request(raw(body))), undefined, "unknown leaf must not block");
  assert.equal(e.bodyRequest(request(raw({envelope: {lab_id: marker}}), {url: endpoint + "/other"})), undefined);
  assert.equal(e.bodyRequest(request(raw({envelope: {lab_id: marker}}), {method: "GET"})), undefined);
  assert.equal(e.bodyRequest(request(raw({envelope: {lab_id: marker}}), {type: "main_frame"})), undefined);
  assert.equal(e.counts().body, 2);
  const state = JSON.stringify(e.counts());
  for (const value of [marker, endpoint, bodyEntry.digest, keyHex]) assert.ok(!state.includes(value));
});

test("bounded body handling rejects absent, malformed, truncated, oversized, file and ambiguous representations", () => {
  const e = engine();
  for (const body of [undefined, {error: "unavailable"}, raw("not json"),
    raw("x".repeat(16385)), {raw: [{file: "/not-read"}]}, {raw: [{bytes: new Uint8Array([0xff]).buffer}]},
    {raw: [{bytes: Buffer.from("bad")}]}, {raw: Array.from({length:17}, () => ({bytes: new ArrayBuffer(1)}))},
    {raw: [{bytes: new ArrayBuffer(1)}], formData: {}},
  ]) assert.equal(e.bodyRequest(request(body)), undefined);
  assert.equal(e.counts().bodyUnsupported, 9);
});

test("parsed form data matches only the single admitted field; duplicate values do not enforce", () => {
  const field = ["lab_id"], e = engine([{...bodyEntry, leafPath: field, digest: expected(endpoint, field, marker)}]);
  assert.deepEqual(e.bodyRequest(request({formData: {lab_id: [marker]}})), {cancel: true});
  assert.equal(e.bodyRequest(request({formData: {lab_id: [marker, "control"]}})), undefined);
  assert.equal(e.bodyRequest(request({formData: {other: [marker]}})), undefined);
  assert.equal(e.bodyRequest(request({formData: {lab_id: marker}})), undefined);
});

test("host scoping and explicit opt-in: no lab matcher can inspect real origins, wildcard host or ambiguous route", () => {
  for (const e of [{...bodyEntry, host: "example.com"}, {...bodyEntry, host: "*.managed.test"},
    {...bodyEntry, host: "localhost"}, {...bodyEntry, path: "/a/../report"}, {...bodyEntry, path: "/report*"},
    {...bodyEntry, leafPath: []}, {...bodyEntry, digest: "wrong"}, {...bodyEntry, type: "main_frame"}]) assert.throws(() => engine([e]));
  assert.throws(() => engine([preEntry, preEntry]), /overlapping/);
  assert.throws(() => engine([bodyEntry, {...preEntry, host: bodyEntry.host}]), /overlapping/);
  assert.throws(() => wr.compile({entries: [bodyEntry], fixtureKey: ""}), /invalid/);
  assert.throws(() => wr.install({runtime:{getManifest: () => ({permissions:["webRequest"]})}}, {entries: []}), /permission/);
});

test("native registration requests body only on admitted synthetic route, no async or effectful decision", () => {
  const registered = [];
  const chrome = {runtime: {getManifest: () => ({permissions: ["webRequest", "webRequestBlocking"]})},
    webRequest: {onBeforeRequest: {addListener: (callback, filter, extra) => registered.push({callback, filter, extra})}}};
  const observation = wr.install(chrome, {entries: [preEntry, bodyEntry], fixtureKey: keyHex});
  assert.deepEqual(registered[0].extra, ["blocking"]);
  assert.deepEqual(registered[1].extra, ["blocking", "requestBody"]);
  assert.deepEqual(registered[1].filter.urls, [endpoint + "*"]);
  assert.deepEqual(registered[1].callback(request(raw({envelope: {lab_id: marker}}))), {cancel: true});
  assert.deepEqual(Object.keys(observation).sort(), ["counts", "size"]);
});

test("indexed fixture decisions exceed the DNR 30k rule count without broadening browser URL filters", () => {
  const entries = Array.from({length: 31001}, (_, i) => ({...preEntry, path: "/fixture/" + i}));
  const e = engine(entries);
  assert.equal(e.size, 31001);
  assert.deepEqual(e.preUrls, ["https://pre.managed.test/*"]);
  assert.deepEqual(e.preRequest({url: "https://pre.managed.test/fixture/31000", method: "GET", type: "script"}), {cancel:true});
  assert.equal(e.preRequest({url: "https://pre.managed.test/fixture/31001", method: "GET", type: "script"}), undefined);
});
