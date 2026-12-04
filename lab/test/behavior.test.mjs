import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {rawSession, PHRASE} from "../behavior/streams.mjs";
import {shape, SHAPER, verdict} from "../behavior/run.mjs";
await import("../behavior/metrics.js");
const M = globalThis.BehaviorMetrics;

test("pointer rate and jitter come from the intervals the page saw", () => {
  const at = (step, n, jitter = () => 0) => Array.from({length: n}, (_, i) => ({t: i * step + jitter(i)}));
  assert.equal(M.pointerRate(at(1, 500)).rateHz, 1000);
  const sixty = M.pointerRate([...at(16.667, 60), ...at(16.667, 60).map((s) => ({t: s.t + 2000}))]);
  assert.equal(sixty.rateHz, 60);
  assert.ok(sixty.jitterMs < 0.01);
  const gappy = M.pointerRate(at(16.667, 60).filter((_, i) => i % 5));
  assert.equal(gappy.rateHz, 60, "a pointer that stops for a tick keeps its rate");
  assert.ok(gappy.jitterMs < 0.01 && gappy.intervalMs.sd > 5, "and its stops are not jitter");
});

test("wheel entropy is zero for one step size and counts sideways drift", () => {
  assert.deepEqual([M.wheelEntropy([{dy: 40, dx: 0, mode: 0}, {dy: 40, dx: 0, mode: 0}]).bits, M.wheelEntropy([{dy: 40, dx: 0, mode: 0}]).distinct], [0, 1]);
  const w = M.wheelEntropy([{dy: 1, dx: 0, mode: 0}, {dy: 2, dx: 1, mode: 0}, {dy: 3, dx: 0, mode: 0}, {dy: 4, dx: 0, mode: 0}]);
  assert.equal(w.bits, 2);
  assert.equal(w.drift, 0.25);
});

test("dwell pairs each release with its press; flight runs from release to the next press", () => {
  const k = M.keyTimings([{type: "keydown", code: "KeyA", t: 0}, {type: "keydown", code: "KeyB", t: 50}, {type: "keyup", code: "KeyA", t: 90},
    {type: "keyup", code: "KeyB", t: 130}, {type: "keydown", code: "KeyC", t: 200}, {type: "keyup", code: "KeyC", t: 280}]);
  assert.deepEqual(k.dwellMs.n, 3);
  assert.equal(k.dwellMs.median, 80);
  assert.deepEqual([k.flightMs.n, k.flightMs.median], [1, 70], "a press before any release (rollover) has no flight");
});

test("sanity checks catch an untrusted event, an orphan input or keyup, a stray click and a scroll mismatch", () => {
  const base = () => ({pointer: [], buttons: [], clicks: [], wheel: [], keys: [], scrollStart: 0, scrollY: 0, clamped: false});
  const ok = base();
  ok.keys = [{type: "keydown", code: "KeyA", trusted: true}, {type: "input", trusted: true}, {type: "keyup", code: "KeyA", trusted: true}];
  ok.clicks = [{onTarget: true, inside: true, trusted: true}];
  ok.wheel = [{dy: 40, dx: 0, mode: 0, trusted: true}, {dy: 40, dx: 0, mode: 0, trusted: true}];
  ok.scrollY = 80;
  assert.deepEqual(Object.values(M.sanity(ok)).slice(0, 5), [true, true, true, true, true]);
  const bad = structuredClone(ok);
  bad.keys = [{type: "input", trusted: false}, {type: "keyup", code: "KeyB", trusted: true}, {type: "keydown", code: "KeyA", trusted: true}];
  bad.clicks[0].inside = false;
  bad.scrollY = 120;
  assert.deepEqual(Object.values(M.sanity(bad)).slice(0, 5), [false, false, false, false, false]);
  assert.equal(M.sanity(base()).trusted, null, "nothing to check is not a pass");
});

test("the replayed session is fixed and covers every check", () => {
  const a = rawSession(), b = rawSession();
  assert.deepEqual(a, b);
  assert.ok(a.every((r, i) => i === 0 || r.t >= a[i - 1].t - 200), "roughly in time order");
  assert.equal(a.filter((r) => r.type === "keydown").length, PHRASE.length);
  assert.equal(a.filter((r) => r.type === "down").length, 5);
  assert.ok(a.some((r) => r.type === "wheel" && r.momentum) && a.some((r) => r.type === "wheel" && r.deltaX));
});

test("the shaper's schedule, when built, puts the pointer on 60 Hz and drops inertia", {skip: !fs.existsSync(SHAPER) && "macos/input-shaper/build.sh not run"}, () => {
  const raw = rawSession(), shaped = shape(raw, {seed: 3});
  const moves = shaped.filter((r) => r.type === "move").map((r) => ({t: r.t}));
  assert.equal(Math.round(M.pointerRate(moves).rateHz), 60);
  assert.ok(!shaped.some((r) => r.type === "wheel" && !r.notch), "only notches reach the page");
  assert.ok(shaped.filter((r) => r.type === "keydown").map((r) => r.code).join() === raw.filter((r) => r.type === "keydown").map((r) => r.code).join(), "keys in order");
});

test("the verdict needs every sanity check and the shaped measures", () => {
  const raw = {pointer: {rateHz: 1000, jitterMs: 0.1}, wheel: {bits: 6, drift: 0.2}, keys: {dwellMs: {sd: 16}}};
  const shaped = {pointer: {rateHz: 60, jitterMs: 0.3}, wheel: {bits: 0, drift: 0}, keys: {dwellMs: {sd: 18}},
    sanity: {trusted: true, inputAfterKeydown: true, keyupAfterKeydown: true, clicksInside: true, scrollMatchesWheel: true}};
  assert.equal(verdict(raw, shaped).pass, true);
  assert.equal(verdict(raw, {...shaped, sanity: {...shaped.sanity, scrollMatchesWheel: null}}).pass, false, "an unchecked check is not a pass");
});
