"use strict";
// Learning telemetry: per (top site, third party) daily aggregates and feedback, in the /learn batch contract.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const T = require("../../browser/core/telemetry.js");

const NOW = new Date(2026, 11, 1, 12, 0, 0).getTime();

test("path privacy corpus removes identifiers before reversible encoding and truncation", () => {
  const cases = require("../fixtures/telemetry-paths.json");
  for (const [input, expected] of cases) {
    assert.equal(T.normalizePath(input), expected, input);
    const agg = T.create(NOW);
    const d = {site: "a.example", party: "t.example", type: "image", path: input, now: NOW};
    T.request(agg, d); T.blocked(agg, d);
    const row = JSON.parse(T.drain(agg)).observations[0];
    for (const group of ["paths", "blocked_paths"]) {
      const actual = Object.keys(row.features[group] || {}).map(k => T.decodeKey(k).text);
      assert.equal(actual.length, expected ? 1 : 0, `${group}: ${input}`);
      for (const value of actual) assert.match(value, /^(?:\/(?:\{(?:word|num|hex|uuid|other)\})?)+$/);
    }
  }
  assert.equal(T.normalizePath("/reset/" + "secret".repeat(100)), "/reset/_id");
});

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
  assert.deepEqual(row.features.paths, {[T.encodeKey("/{other}")]: 2, [T.encodeKey("/{word}")]: 1}, "group by structural shape");
  assert.deepEqual(row.features.blocked_paths, {[T.encodeKey("/{other}")]: 1});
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
  for (let i = 0; i < 40; i++) T.request(agg, {site: "a.example", party: "t.example", type: "image", path: `/${i % 2 ? "collect" : "p"}/${i % 4 < 2 ? "123" : "abcdef12"}/${i % 8 < 4 ? "api" : "p"}/${i % 16 < 8 ? "p" : "users"}`, qnames: [`n${i}`, "bad name!"], now: NOW});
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
  assert.equal(T.feedback(agg, {host: "ck_xtid", signal: "undo"}), false, "a parameter name is not a host");
  assert.equal(T.feedback(agg, {host: "T.Example", signal: "undo"}), false, "host names are lower case");
  T.feedback(agg, {host: "u.example", signal: "allow", site: "Not A Site", detail: "y".repeat(400) + "\u00e9"});
  const body = JSON.parse(T.drain(agg));
  assert.deepEqual(body.observations, []);
  assert.deepEqual(body.feedback[0], {host: "t.example", signal: "reload_after_block", site: "a.example", detail: null});
  assert.equal(body.feedback[1].detail, null);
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

test("feature keys: paths and parameter names are written reversibly in the endpoint's alphabet; long ones are marked cut", () => {
  for (const text of ["/collect", "/a_b/c:d", "/x y/\u00fc?", "/_zz", "/tr/", "utm_source", "a[b]"]) {
    const key = T.encodeKey(text);
    assert.match(key, T.KEY, key);
    assert.deepEqual(T.decodeKey(key), {text, truncated: false}, text);
  }
  const long = T.encodeKey("/" + "segment/".repeat(20));
  assert.match(long, T.KEY);
  assert.equal(T.decodeKey(long).truncated, true);
  assert.ok(("/" + "segment/".repeat(20)).startsWith(T.decodeKey(long).text));
  assert.equal(T.encodeKey(""), null);
});

// guard.py parse_learn_batch, the live endpoint's validation: one entry outside it rejects the whole batch.
function guardAccepts(body) {
  const batch = JSON.parse(body);
  const number = (v) => typeof v === "number" && Number.isFinite(v);
  const printable = (v, n) => typeof v === "string" && v.length > 0 && v.length <= n && /^[\x20-\x7e\u00a0-\uffff]*$/.test(v);
  if (Object.keys(batch).some((k) => !["schema", "observations", "feedback"].includes(k)) || batch.schema !== 1) return "shape";
  if (batch.observations.length > 2000 || batch.feedback.length > 200) return "counts";
  for (const o of batch.observations) {
    if (Object.keys(o).some((k) => !["day", "layer", "actor", "host", "site", "count", "blocked", "features"].includes(k))) return "observation fields";
    if (o.layer !== "browser" || !T.HOST.test(o.host) || !printable(o.actor, 200)) return `observation ${o.host}`;
    if (![o.count, o.blocked].every((n) => Number.isInteger(n) && n >= 0 && n <= 1e6)) return "counts";
    const f = o.features;
    if (Object.keys(f).length > 64) return "features";
    for (const [k, v] of Object.entries(f)) {
      if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(k)) return `feature key ${k}`;
      if (v && typeof v === "object") {
        if (Object.keys(v).length > 64 || !Object.entries(v).every(([kk, vv]) => /^[A-Za-z0-9_.:-]{1,64}$/.test(kk) && number(vv))) return `nested ${k}`;
      } else if (!(number(v) || typeof v === "boolean" || printable(v, 200))) return `value ${k}`;
    }
  }
  for (const fb of batch.feedback) {
    if (Object.keys(fb).some((k) => !["host", "signal", "site", "detail"].includes(k))) return "feedback fields";
    if (!T.HOST.test(fb.host) || !T.SIGNALS.includes(fb.signal) || (fb.site !== null && !T.HOST.test(fb.site))) return `feedback ${fb.host}`;
    if (fb.detail !== null && !printable(fb.detail, 200)) return "detail";
  }
  return true;
}

test("every batch passes the live guard's /learn validation, even with hostile paths, names and hosts", () => {
  const agg = T.create(NOW);
  const weird = ["/a b", "/\u00e9t\u00e9", "/x%20y", "/semi;colon", "/" + "z".repeat(300), "/tab\tchar", "/q?x", "/~user/!$&'()*+,=@"];
  for (let i = 0; i < 2500; i++) {
    const site = i % 3 ? `site-${i}.example` : "[::1]";
    T.request(agg, {site, party: i % 7 ? `t${i % 50}.example` : "localhost", type: "image", host: `px.t${i % 50}.example`,
      path: weird[i % weird.length], qnames: ["uid", "we ird", "a[b]", "x".repeat(70)], ids: 1, cookie: true, now: NOW});
    T.blocked(agg, {site: `site-${i}.example`, party: "t.example", type: "script", category: "learned-browser-T2", path: weird[(i + 1) % weird.length], now: NOW});
  }
  for (let i = 0; i < 300; i++) T.feedback(agg, {host: `h${i}.example`, signal: "pause", site: "a.example", detail: `${i} s after a block \u2014 ok`});
  T.consent(agg, {site: "c.example", outcome: "stored_accept_fixed", now: NOW});
  T.decision(agg, {site: "c.example", party: "t.example", kind: "param", tier: "T1", now: NOW});
  let batches = 0;
  for (let body = T.drain(agg); body; body = T.drain(agg)) {
    assert.equal(guardAccepts(body), true, `batch ${batches}`);
    assert.ok(Buffer.byteLength(body) <= T.MAX_BYTES);
    batches++;
  }
  assert.ok(batches >= 2, "more than 2000 rows or 200 feedback events go out in several batches");
});

test("email outcomes go on the tracker's own row; the companion snapshot keeps the day's largest counts", () => {
  const agg = T.create(NOW);
  T.email(agg, {party: "awstrack.me", outcome: "direct", now: NOW});
  T.email(agg, {party: "awstrack.me", outcome: "direct", now: NOW});
  T.email(agg, {party: "sendgrid.net", outcome: "stopped", now: NOW});
  T.email(agg, {party: "sendgrid.net", outcome: "bogus", now: NOW});
  T.snapshot(agg, {shadow: 4, active: 2, demoted: 1, undone: 0}, NOW);
  T.snapshot(agg, {shadow: 3, active: 5, demoted: 1, undone: 1}, NOW + 1000);
  const body = T.drain(agg);
  assert.equal(guardAccepts(body), true);
  const rows = JSON.parse(body).observations;
  assert.deepEqual(rows.find((o) => o.host === "awstrack.me").features.email, {direct: 2});
  assert.deepEqual(rows.find((o) => o.host === "sendgrid.net").features.email, {stopped: 1});
  const me = rows.find((o) => o.host === T.COMPANION);
  assert.equal(me.actor, T.COMPANION);
  assert.equal(me.count, 0);
  assert.deepEqual([me.features.decisions_shadow_max, me.features.decisions_active_max, me.features.decisions_demoted_max, me.features.decisions_undone_max], [4, 5, 1, 1]);
});
