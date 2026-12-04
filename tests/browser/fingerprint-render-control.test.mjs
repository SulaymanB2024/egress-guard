import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import {renderControl} from "./fingerprint/render-control.mjs";
import {fixtureTargets} from "./fingerprint/targets.mjs";

function renderFixture({visible = true, correctBox = true, stallAfter = Infinity} = {}) {
  const listeners = new Map(), stats = {boxReads: 0, frames: 0, removed: 0};
  const node = {style: {}, isConnected: false, getBoundingClientRect() { stats.boxReads++; return {width: correctBox ? 8 : 0, height: correctBox ? 8 : 0}; }, remove() { stats.removed++; this.isConnected = false; }};
  const document = {visibilityState: visible ? "visible" : "hidden", body: {isConnected: true, append(item) { item.isConnected = true; }},
    createElement() { return node; }, addEventListener(name, callback) { listeners.set(name, callback); }, removeEventListener(name) { listeners.delete(name); }};
  const realm = {document, performance, innerWidth: 1024, setTimeout, clearTimeout,
    requestAnimationFrame(callback) { stats.frames++; return setTimeout(callback, stats.frames > stallAfter ? 1000 : 0); }, cancelAnimationFrame: clearTimeout};
  return {stats, listeners, visible() { document.visibilityState = "visible"; listeners.get("visibilitychange")?.(); },
    run(timeout = 100) { return vm.runInNewContext(`(${renderControl.toString()})(${timeout})`, realm); }};
}

test("render calibration waits for two frame opportunities and reads its sentinel exactly once", async () => {
  const fixture = renderFixture(), result = await fixture.run();
  assert.equal(result.status, "PASS"); assert.equal(result.facts.calibration_box_correct, true);
  assert.equal(result.facts.first_frame_complete, true); assert.equal(result.facts.second_frame_complete, true);
  assert.equal(fixture.stats.frames, 2); assert.equal(fixture.stats.boxReads, 1); assert.equal(fixture.stats.removed, 1);
});

test("hidden documents fail the bounded precondition without measuring or rerolling", async () => {
  const fixture = renderFixture({visible: false}), result = await fixture.run(5);
  assert.equal(result.status, "CONTROL_FAILED"); assert.equal(result.reason, "fixture-render-timeout");
  assert.equal(result.facts.first_frame_complete, false); assert.equal(result.facts.second_frame_complete, false);
  assert.equal(fixture.stats.boxReads, 0); assert.equal(fixture.stats.frames, 0); assert.equal(fixture.listeners.size, 0);
});

test("a visible document with a starved compositor reports the incomplete frame phase", async () => {
  const fixture = renderFixture({stallAfter: 1}), result = await fixture.run(25);
  assert.equal(result.status, "CONTROL_FAILED"); assert.equal(result.reason, "fixture-render-timeout");
  assert.equal(result.facts.document_visible, true); assert.equal(result.facts.first_frame_complete, true); assert.equal(result.facts.second_frame_complete, false);
  assert.equal(fixture.stats.boxReads, 0);
});

test("reactivation can satisfy readiness before measurement; an incorrect box still fails once", async () => {
  const fixture = renderFixture({visible: false});
  const pending = fixture.run(); fixture.visible();
  assert.equal((await pending).status, "PASS"); assert.equal(fixture.stats.boxReads, 1);
  const broken = renderFixture({correctBox: false});
  assert.equal((await broken.run()).status, "CONTROL_FAILED"); assert.equal(broken.stats.boxReads, 1);
});

test("target lifecycle closes only this disposable extension's exact welcome page", async () => {
  const calls = [], handlers = new Map(), state = {targets: [
    {targetId: "welcome", type: "page", url: "chrome-extension://owned/welcome.html"},
    {targetId: "web", type: "page", url: "http://eg-eval-a.test/page"},
    {targetId: "foreign", type: "page", url: "chrome-extension://foreign/welcome.html"},
    {targetId: "popup", type: "page", url: "chrome-extension://owned/popup.html"},
  ]};
  const browser = {on(name, callback) { handlers.set(name, callback); }, async cdp(method, params, session) {
    calls.push({method, params, session});
    return method === "Target.getTargets" ? {targetInfos: state.targets} : {success: true};
  }};
  const targets = await fixtureTargets(browser, "owned");
  await targets.activate("fixture"); await targets.activate("fixture");
  handlers.get("Target.targetInfoChanged")({targetInfo: {targetId: "late", type: "page", url: "chrome-extension://owned/welcome.html"}});
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls.filter(row => row.method === "Target.closeTarget").map(row => row.params.targetId), ["welcome", "late"]);
  assert.equal(targets.state.welcome_pages_closed, 2); assert.equal(targets.state.fixture_activations, 2);
  assert.ok(calls.filter(row => row.method === "Page.bringToFront").every(row => row.session === "fixture"));
});
