"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const T = require("../../browser/core/telemetry.js");

const now = Date.UTC(2026, 11, 1, 12);
const request = {site: "news.example", party: "track.example", type: "image", now};
const rows = agg => JSON.parse(T.drain(agg)).observations;

test("inherited names count as numeric entries and respect the parameter limit", () => {
  const agg = T.create(now);
  const qnames = ["constructor", "toString", "hasOwnProperty", "__proto__"];
  T.request(agg, {...request, qnames});
  T.request(agg, {...request, qnames});
  T.request(agg, {...request, qnames: Array.from({length: 16}, (_, i) => "p" + i)});
  T.request(agg, {...request, qnames: ["valueOf", "constructor"]});
  const names = rows(agg)[0].features.qnames;
  assert.equal(names.constructor, 3);
  assert.equal(names.toString, 2);
  assert.equal(names.hasOwnProperty, 2);
  assert.equal(names[T.encodeKey("__proto__")], 2);
  assert.equal(Object.keys(names).length, 16);
  assert.equal(Object.hasOwn(names, "valueOf"), false);
});

test("query keys containing addresses and malformed name lists do not enter the aggregate", () => {
  const agg = T.create(now);
  const url = new URL("https://track.example/pixel?alice%40example.com&src=private");
  for (const qnames of [[...url.searchParams.keys()], null, "private"]) {
    T.request(agg, {...request, path: url.pathname, qnames});
  }
  const [row] = rows(agg);
  assert.equal(row.count, 3);
  assert.deepEqual(row.features.qnames, {src: 1});
});

test("late completions preserve both timestamp extremes and a fresh aggregate starts empty", () => {
  const agg = T.create(now);
  T.request(agg, {...request, now: now + 2000});
  T.blocked(agg, {...request, now: now + 4000});
  T.request(agg, request);
  const [row] = rows(agg);
  assert.equal(row.features.first_ts_min, now / 1000);
  assert.equal(row.features.last_ts_max, now / 1000 + 4);
  assert.equal(T.empty(agg), true);
  const next = T.create(now + 86400000);
  T.request(next, {...request, now: now + 86400000});
  const [fresh] = rows(next);
  assert.equal(fresh.count, 1);
  assert.equal(fresh.blocked, 0);
  assert.equal(fresh.features.first_ts_min, now / 1000 + 86400);
});

test("incomplete or invalid snapshots preserve prior maxima and never reset request counters", () => {
  const agg = T.create(now);
  T.blocked(agg, {...request, site: T.COMPANION, party: T.COMPANION});
  T.snapshot(agg, {shadow: 4, active: 2}, now);
  T.snapshot(agg, {shadow: Infinity, active: 1e12 + 1, demoted: -1, undone: 0.5}, now);
  T.snapshot(agg, null, now);
  const [row] = rows(agg);
  assert.equal(row.blocked, 1);
  assert.equal(row.count, 1);
  assert.deepEqual(["shadow", "active", "demoted", "undone"].map(k => row.features[`decisions_${k}_max`]), [4, 2, 0, 0]);
});

test("invalid consent deltas cannot poison numeric counters in an otherwise valid batch", () => {
  const agg = T.create(now);
  for (const n of [2, "3", -1, null, 1.5, Infinity, NaN, 1e12, 1]) {
    T.consent(agg, {site: request.site, outcome: "rejected", n, now});
  }
  assert.deepEqual(rows(agg)[0].features.consent, {rejected: 3});
});

test("one full request row cannot invalidate the rest of a native batch", () => {
  const agg = T.create(now);
  T.request(agg, request);
  // Seed the boundary without replaying a million events.
  const current = agg.rows.values().next().value;
  current.count = current.features.types.image = 999999;
  T.blocked(agg, request);
  T.blocked(agg, request);
  T.request(agg, request);
  T.request(agg, {...request, party: "other.example"});
  const [full, other] = rows(agg);
  assert.equal(full.count, 1000000);
  assert.equal(full.blocked, 1);
  assert.equal(full.features.types.image, full.count);
  assert.equal(other.count, 1);
  assert.equal(agg.dropped, 2);
});
