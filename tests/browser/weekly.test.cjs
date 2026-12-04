"use strict";
// core/weekly.js: seven local days of counts for the popup's Learning tab. Counts only, bounded, junk reads as empty.
const test = require("node:test");
const assert = require("node:assert/strict");
const W = require("../../browser/core/weekly.js");
const EGWeekly = globalThis.EGWeekly || W;

const DAY = 24 * 3600 * 1000;
const NOW = new Date(2026, 11, 3, 15, 0).getTime();

test("counts add up per name over the last seven local days, and older days drop out", () => {
  const w = EGWeekly.create();
  EGWeekly.add(w, "consent_rejected", NOW - 8 * DAY);
  EGWeekly.add(w, "consent_rejected", NOW - 6 * DAY);
  EGWeekly.add(w, "consent_rejected", NOW);
  EGWeekly.add(w, "email_direct", NOW, 2);
  const t = EGWeekly.totals(w, NOW);
  assert.equal(t.consent_rejected, 2, "the day eight days ago is outside the window");
  assert.equal(t.email_direct, 2);
  assert.equal(t.consent_confirmed, 0, "every name is present, zero when nothing happened");
  assert.equal(Object.keys(w.days).length, 2, "adding prunes days outside the window");
});

test("unknown names, bad amounts and malformed stored state are refused or read as empty", () => {
  const w = EGWeekly.create();
  assert.equal(EGWeekly.add(w, "site:example.com", NOW), false);
  assert.equal(EGWeekly.add(w, "email_stopped", NOW, 0), false);
  assert.equal(EGWeekly.add(w, "email_stopped", NOW, 1.5), false);
  for (const junk of [null, 7, "x", {schema: 2, days: {}}, {schema: 1, days: null}, {schema: 1, days: {"2026-12-03": {consent_rejected: -1, other: 4}}}]) {
    assert.deepEqual(EGWeekly.clean(junk, NOW), {schema: 1, days: {}});
  }
  const kept = EGWeekly.clean({schema: 1, days: {[EGWeekly.dayOf(NOW)]: {consent_rejected: 3, site: "a.example"}, "1999-01-01": {consent_rejected: 9}}}, NOW);
  assert.deepEqual(kept.days, {[EGWeekly.dayOf(NOW)]: {consent_rejected: 3}}, "only known names, only days in the window");
});

test("blocks, threats, cleaned links and removed cookies are counted like the rest, in amounts", () => {
  const w = EGWeekly.create();
  EGWeekly.add(w, "blocked", NOW - DAY);
  EGWeekly.add(w, "blocked", NOW, 40);
  EGWeekly.add(w, "threats", NOW);
  EGWeekly.add(w, "links", NOW, 3);
  EGWeekly.add(w, "cookies", NOW, 2);
  assert.deepEqual(EGWeekly.totals(w, NOW), {blocked: 41, threats: 1, links: 3, cookies: 2, consent_rejected: 0, consent_confirmed: 0,
    consent_corrected: 0, email_direct: 0, email_stopped: 0});
  assert.deepEqual(EGWeekly.clean(JSON.parse(JSON.stringify(w)), NOW), w, "a stored week reads back unchanged");
});
