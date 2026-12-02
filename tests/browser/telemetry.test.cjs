"use strict";
// Learning telemetry: per (top site, third party) daily aggregates and feedback, in the /learn batch contract.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const T = require("../../browser/core/telemetry.js");

const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);

test("feedback signals are exactly learn/store.py SIGNALS", () => {
  const store = fs.readFileSync(path.join(__dirname, "../../learn/store.py"), "utf8");
  const match = store.match(/^SIGNALS = \(([^)]*)\)/m);
  assert.ok(match, "SIGNALS tuple in learn/store.py");
  const names = [...match[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
  assert.deepEqual([...T.SIGNALS], names);
});

test("requests aggregate per site and party with types, identifier evidence, beacons, paths and parameter names", () => {
  const agg = T.create(NOW);
  T.request(agg, {site: "news.example", party: "t.example", type: "image", path: "/p.gif", qnames: ["uid", "v"], ids: 1, now: NOW});
  T.request(agg, {site: "news.example", party: "t.example", type: "ping", path: "/collect", cookie: true, now: NOW + 1000});
  T.request(agg, {site: "news.example", party: "t.example", type: "script", path: "/sdk.js", now: NOW + 2000});
  T.blocked(agg, {site: "news.example", party: "t.example", type: "image", category: "trackers", path: "/px", now: NOW + 3000});
  T.decision(agg, {site: "news.example", party: "t.example", kind: "party", tier: "T0", now: NOW + 3000});
  T.consent(agg, {site: "news.example", outcome: "rejected", now: NOW});
  const body = JSON.parse(T.drain(agg));
  assert.equal(body.schema, 1);
  assert.deepEqual(Object.keys(body), ["schema", "observations", "feedback"]);
  const row = body.observations.find((o) => o.host === "t.example");
  assert.deepEqual({layer: row.layer, actor: row.actor, host: row.host, count: row.count, blocked: row.blocked},
    {layer: "browser", actor: "news.example", host: "t.example", count: 4, blocked: 1});
  assert.deepEqual(row.features.types, {image: 2, ping: 1, script: 1});
  assert.equal(row.features.id_query, 1);
  assert.equal(row.features.id_cookie, 1);
  assert.equal(row.features.beacon, 2, "a ping, and an image carrying an identifier");
  assert.deepEqual(row.features.paths, {"/p.gif": 1, "/collect": 1, "/sdk.js": 1});
  assert.deepEqual(row.features.blocked_paths, {"/px": 1});
  assert.deepEqual(row.features.blocked_by, {trackers: 1});
  assert.deepEqual(row.features.qnames, {uid: 1, v: 1});
  assert.deepEqual(row.features.learned, {party_T0: 1});
  assert.equal(row.features.first_ts_min, Math.floor(NOW / 1000));
  assert.equal(row.features.last_ts_max, Math.floor((NOW + 3000) / 1000));
  const own = body.observations.find((o) => o.host === "news.example");
  assert.deepEqual(own.features.consent, {rejected: 1});
  assert.deepEqual(body.feedback, []);
  assert.equal(T.drain(agg), null, "drained");
  assert.equal(JSON.stringify(body).includes("?"), false, "no query strings, no values");
});

test("paths and parameter names are capped per row; no query values are kept", () => {
  const agg = T.create(NOW);
  for (let i = 0; i < 40; i++) T.request(agg, {site: "a.example", party: "t.example", type: "image", path: `/p${i}`, qnames: [`n${i}`, "bad name!"], now: NOW});
  const row = JSON.parse(T.drain(agg)).observations[0];
  assert.equal(Object.keys(row.features.paths).length, 8);
  assert.equal(Object.keys(row.features.qnames).length, 16);
  assert.equal("bad name!" in row.features.qnames, false);
  assert.equal(row.count, 40);
});

test("feedback takes only store signals and bounded fields", () => {
  const agg = T.create(NOW);
  assert.equal(T.feedback(agg, {host: "t.example", signal: "reload_after_block", site: "a.example", detail: "reload 1.2 s after a block"}), true);
  assert.equal(T.feedback(agg, {host: "t.example", signal: "made_up"}), false);
  assert.equal(T.feedback(agg, {host: "", signal: "pause"}), false);
  T.feedback(agg, {host: "x".repeat(400), signal: "allow", detail: "y".repeat(400)});
  const body = JSON.parse(T.drain(agg));
  assert.deepEqual(body.observations, []);
  assert.deepEqual(body.feedback[0], {host: "t.example", signal: "reload_after_block", site: "a.example", detail: "reload 1.2 s after a block"});
  assert.equal(body.feedback[1].host.length, 253);
  assert.equal(body.feedback[1].detail.length, 200);
  assert.equal(body.feedback[1].site, null);
});

test("a batch never exceeds 256 KB; the rest waits for the next batch", () => {
  const agg = T.create(NOW);
  for (let s = 0; s < 3000; s++) {
    for (let i = 0; i < 8; i++) T.request(agg, {site: `site-${s}.example`, party: "t.example", type: "image", path: `/a-fairly-long-path-${i}/${"x".repeat(60)}`, qnames: ["uid"], now: NOW});
  }
  let batches = 0, rows = 0;
  for (let body = T.drain(agg); body; body = T.drain(agg)) {
    assert.ok(Buffer.byteLength(body) <= T.MAX_BYTES, `batch ${batches} is ${Buffer.byteLength(body)} bytes`);
    rows += JSON.parse(body).observations.length;
    batches++;
  }
  assert.ok(batches >= 2, `${batches} batches`);
  assert.equal(rows, 3000, "every row went out once");
  assert.equal(T.empty(agg), true);
});

test("a new day starts a new aggregate", () => {
  const agg = T.create(NOW);
  assert.equal(T.stale(agg, NOW + 3600000), false);
  assert.equal(T.stale(agg, NOW + 86400000), true);
  assert.equal(agg.day, "2026-12-01");
});
