// What the lab reads from a CreepJS page (lab/lib/adversary.mjs), on text shaped like the page's innerText. No browser.
import test from "node:test";
import assert from "node:assert/strict";
import {ADVERSARIES, CREEP_SECTIONS, creepSections, reidentified, sectionShifts} from "../lib/adversary.mjs";

const page = (sections, id = "a".repeat(64)) => [
  `FP ID: ${id}`, `Fuzzy: ${"b".repeat(64)}`, "473.80 ms",
  ...Object.entries(sections).flatMap(([name, hash]) => [`${name}${hash}`, "detail line", "ip: 0.0.0.0"]),
  "0 lies", "33% like headless", "0% headless", "0% stealth"].join("\n");
const STOCK = Object.fromEntries(CREEP_SECTIONS.map((name, i) => [name, (0x10000000 + i).toString(16)]));

test("every section hash on the page, under its own name", () => {
  const read = ADVERSARIES.creepjs.read(page(STOCK));
  assert.deepEqual(read.sections, STOCK);
  assert.equal(Object.keys(read.sections).length, 23);
  assert.equal(read.id, "a".repeat(64));
  assert.equal(read.lies, 0);
});

test("a section name with a space, and the first line for each section", () => {
  assert.deepEqual(creepSections("Canvas 2d68bf552d\nCSS Media Queriesbfb51a8a\nNavigator9bef11d8\nNavigator00000000"),
    {"Canvas 2d": "68bf552d", "CSS Media Queries": "bfb51a8a", Navigator: "9bef11d8"});
});

test("lines that end in eight hex characters but are not sections are ignored", () => {
  assert.deepEqual(creepSections("sdp capabilities: 52dcc46c\ntype & base ip: 826115216\nGPUdeadbeef\n"), {});
  assert.deepEqual(creepSections(""), {});
});

test("sections sort into vary, changed from stock Chrome and same as stock Chrome", () => {
  const load = (over) => ({sections: {...STOCK, ...over}});
  const shifts = sectionShifts({
    chrome: [load({WebRTC: "11111111"}), load({WebRTC: "22222222"})],
    shield: [load({WebRTC: "33333333", Navigator: "7a4e01a1", Screen: "aaaaaaaa"}),
             load({WebRTC: "44444444", Navigator: "7a4e01a1", Screen: "bbbbbbbb"})],
  });
  assert.deepEqual(shifts.chrome, {varies: ["WebRTC"], changed: [], same: CREEP_SECTIONS.filter((s) => s !== "WebRTC")});
  assert.deepEqual(shifts.shield.varies, ["WebRTC", "Screen"]);
  assert.deepEqual(shifts.shield.changed, ["Navigator"], "stable but not Chrome's: still links two visits");
  assert.equal(shifts.shield.same.length, 20);
});

test("a section missing from any load of a configuration is left out", () => {
  const {Fonts, ...rest} = STOCK;
  const shifts = sectionShifts({chrome: [{sections: STOCK}, {sections: rest}], standard: [{error: "Chrome exited"}]});
  assert.ok(!shifts.chrome.same.includes("Fonts"));
  assert.equal(shifts.chrome.same.length, 22);
  assert.deepEqual(shifts.standard, {varies: [], changed: [], same: []});
});

test("re-identification counts IDs across fresh profiles", () => {
  assert.deepEqual(reidentified([{id: "x"}, {id: "x"}]), {loads: 2, ids: 1, same: true});
  assert.deepEqual(reidentified([{id: "x"}, {id: "y"}, {error: "e"}]), {loads: 3, ids: 2, same: false});
});
