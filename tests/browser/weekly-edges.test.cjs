"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
require("../../browser/core/weekly.js");
const W = globalThis.EGWeekly;

test("totals apply the same schema, count checks and daily cap as storage reads", () => {
  const now = new Date(2026, 0, 1, 0, 1).getTime();
  const days = {
    "2026-01-01": {blocked: "8", cookies: -2, links: 1.5, email_direct: 4, threats: 2e9},
    "2025-12-31": {blocked: 7, threats: 3},
  };
  const raw = {schema: 1, days};
  const empty = Object.fromEntries(W.NAMES.map(name => [name, 0]));
  for (const missing of [undefined, null, {}, {schema: 2, days}, {schema: 1, days: null}]) {
    assert.deepEqual(W.totals(missing, now), empty);
  }
  assert.deepEqual(W.totals(raw, now), {...empty, blocked: 7, email_direct: 4, threats: 1e9 + 3});
  assert.deepEqual(W.totals(raw, now), W.totals(W.clean(raw, now), now));
});

test("sparse history keeps only recorded days and expires without another write", () => {
  const now = new Date(2026, 0, 1, 23, 59).getTime();
  const raw = {schema: 1, days: {
    "2025-12-25": {links: 100}, "2025-12-26": {links: 3}, "2026-01-02": {links: 50},
  }};
  const week = W.clean(raw, now);
  assert.deepEqual(week.days, {"2025-12-26": {links: 3}});
  assert.equal(W.totals(week, now).links, 3);
  assert.equal(W.totals(week, new Date(2026, 0, 2).getTime()).links, 0);
  assert.deepEqual(week.days, {"2025-12-26": {links: 3}}, "reading totals does not mutate history");
});

test("seven local dates span both spring and fall clock changes", () => {
  for (const [month, date, hour] of [[2, 9, 0], [10, 2, 23]]) {
    const week = W.create();
    const time = offset => new Date(2026, month, date + offset, hour, 30).getTime();
    for (let offset = -7; offset <= 0; offset++) W.add(week, "blocked", time(offset), 2 ** -offset);
    assert.equal(W.totals(week, time(0)).blocked, 127);
    assert.equal(Object.keys(week.days).length, 7);
    assert.equal(week.days[W.dayOf(time(-7))], undefined);
    assert.equal(W.totals(week, time(1)).blocked, 63);
  }
});
