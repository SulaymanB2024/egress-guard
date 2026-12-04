// What the lab reads from a CreepJS page (lab/lib/adversary.mjs), on text shaped like the page's innerText. No browser.
import test from "node:test";
import assert from "node:assert/strict";
import {ADVERSARIES, CREEP_SECTIONS, botGate, creepSections, reidentified, sectionShifts} from "../lib/adversary.mjs";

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
  assert.deepEqual(reidentified([{id: "x"}, {id: "x"}]), {profiles: 2, ids: 1, same: true});
  assert.deepEqual(reidentified([{id: "x"}, {id: "y"}, {error: "e"}]), {profiles: 3, ids: 2, same: false});
  assert.ok(!("loads" in reidentified([])), "a count named loads once overwrote the loads array it was spread over");
});

test("each tracker page's ID and verdicts, from text shaped like its page", () => {
  const read = (name, text) => ADVERSARIES[name].read(text);
  assert.deepEqual(read("fpjs", `Visitor identifier: ${"c".repeat(32)}\nConfidence 0.4`), {id: "c".repeat(32)});
  const pro = read("fppro", "Your Visitor ID is AbCdEfGhIjKlMnOpQrSt\nBot\nNot detected\nVPN\nYou are using a VPN\nBrowser Tampering\nNo\n" +
    "Privacy Settings\nNot detected\nRare Device\nNot detected\nSuspect Score\n3\nVelocity Signals\n2 IPs in 24 h");
  assert.equal(pro.id, "AbCdEfGhIjKlMnOpQrSt");
  assert.equal(pro.vpn, "You are using a VPN");
  assert.deepEqual(ADVERSARIES.fppro.signals(pro), {flags: [], risk: 3}, "the VPN verdict is not the browser's doing");
  assert.deepEqual(ADVERSARIES.fppro.signals({...pro, bot: "You are a bot", tampering: "Yes"}).flags, ["bot", "tampering"]);
  assert.deepEqual(read("thumbmark", "Visitor ID: tm123\nBot\n Yes\nVPN\n No"), {id: "tm123", bot: "Yes", vpn: "No"});
  const scan = read("browserscan", "Your fingerprint authenticity: 80%\nBot Detection: Yes\nvisitor ID 1A2B3C4D\nCanvas\n0A1B2C3D\nAudio\nDEADBEEF\n" +
    "WebGL\n12345678\nClient Rects\n9ABCDEF0");
  assert.deepEqual(scan, {id: "1A2B3C4D", authenticity: "80%", bot: "Yes", canvas: "0A1B2C3D", audio: "DEADBEEF", webgl: "12345678", rects: "9ABCDEF0"});
  assert.deepEqual(ADVERSARIES.browserscan.signals(scan), {flags: ["bot"], score: 80});
  const pix = read("pixelscan", "No masking detected\nAutomated behavior detected\nFont hash " + "a".repeat(32));
  assert.deepEqual(ADVERSARIES.pixelscan.signals(pix), {flags: ["automation"]});
  assert.deepEqual(ADVERSARIES.pixelscan.signals(read("pixelscan", "Masking detected\nNo automated behavior detected")), {flags: ["masking"]});
  assert.deepEqual(read("incolumitas", '{"webdriver": "OK", "headless": "FAIL", "plugins": "FAIL", "headless": "FAIL"}'), {fails: 2, failed: "headless,plugins"});
});

const loads = (each) => ({each});
test("the gate passes a defense that looks no less honest than Chrome", () => {
  // BrowserScan flags headless Chrome as a bot too: the flag alone is not the defense's doing.
  const gate = botGate({browserscan: {
    chrome: loads([{bot: "Yes", authenticity: "95%"}, {bot: "Yes", authenticity: "100%"}]),
    standard: loads([{bot: "Yes", authenticity: "95%"}, {bot: "Yes", authenticity: "100%"}]),
  }});
  assert.deepEqual(gate, {passed: true, failures: {}, skipped: []});
});

test("the gate fails a lower authenticity, a new flag and a higher risk", () => {
  const gate = botGate({
    browserscan: {chrome: loads([{bot: "Yes", authenticity: "95%"}, {bot: "Yes", authenticity: "100%"}]),
      shield: loads([{bot: "Yes", authenticity: "80%"}, {bot: "Yes", authenticity: "80%"}, {error: "timeout"}])},
    pixelscan: {chrome: loads([{masking: "No masking detected"}]), shield: loads([{masking: "Masking detected"}])},
    incolumitas: {chrome: loads([{fails: 2}, {fails: 3}]), shield: loads([{fails: 5}, {fails: 5}]), blend: loads([{fails: 3}])},
  });
  assert.equal(gate.passed, false);
  assert.deepEqual(gate.failures.shield, ["browserscan: score 80, chrome 95 or more", "pixelscan: masking, which chrome never got",
    "incolumitas: risk 5, chrome 3 at most"]);
  assert.equal(gate.failures.blend, undefined);
});

test("a noisy pair is judged by its better middle value", () => {
  const gate = botGate({fppro: {chrome: loads([{suspect: "30"}, {}]), shield: loads([{suspect: "26"}, {suspect: "36"}])}});
  assert.equal(gate.passed, true, "26 and 36 against 30: not a regression on two loads");
});

test("a page with no readable Chrome load is skipped and named, not passed silently", () => {
  const gate = botGate({browserscan: {chrome: loads([{error: "timeout"}]), shield: loads([{bot: "Yes", authenticity: "10%"}])}});
  assert.deepEqual(gate, {passed: true, failures: {}, skipped: ["browserscan"]});
});
