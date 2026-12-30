"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const {Document, userClick} = require("./support/dom-stub.cjs");

function load() {
  const document = new Document(), context = vm.createContext({document});
  for (const file of ["core/companies.js", "popup-summary.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../../browser", file), "utf8"), context);
  }
  return {document, EGSummary: context.EGSummary};
}

function summary(state) {
  const {document, EGSummary} = load();
  const box = document.createElement("div"), title = document.createElement("h2"), ul = document.createElement("ul");
  const full = {site: "page.example", feedback: "debug", ...state};
  let opened = false;
  EGSummary.render(box, {state: full, sums: state.counts, open: () => { opened = true; }});
  const total = EGSummary.list(title, ul, {state: full, sums: state.counts, labelOf: id => id});
  return {find: selector => box.querySelector(selector), text: selector => box.querySelector(selector).textContent,
    total, title: title.textContent, rows: ul.children.map(li => ({text: li.textContent, state: li.dataset.state,
      count: li.querySelector(".count").textContent})), opened: () => opened};
}

test("a threat-only log warns and names the address, never an empty page", () => {
  const {find, text, rows, title} = summary({blocked: [{host: "flagged.example", list: "threats", count: 3}]});
  assert.equal(text(".words"), "We stopped a dangerous address.");
  assert.equal(find(".answer").dataset.state, "threat");
  assert.equal(text(".address"), "flagged.example");
  assert.equal(text("#blocked-count"), "3");
  assert.equal(title, "3 things blocked");
  assert.deepEqual(rows, [{text: "flagged.exampleDangerous3", state: "threat", count: "3"}]);
});

test("a listed subdomain cannot implicate its sibling or absorb that sibling's count", () => {
  const {text, rows} = summary({blocked: [
    {host: "ads.publisher.example", list: "easylist", count: 2},
    {host: "flagged.publisher.example", list: "threats", count: 1},
  ]});
  assert.equal(text(".address"), "flagged.publisher.example");
  assert.deepEqual(rows.filter(r => r.state === "threat").map(r => r.count), ["1"]);
  assert.deepEqual(rows.filter(r => r.state !== "threat").map(r => r.count), ["2"]);
  assert.equal(text("#blocked-count"), "3");
});

test("a cleaned link is reported as cleaning, never as a block", () => {
  const {find, text, rows, total} = summary({blocked: [{host: "redirect.example", list: "links", count: 4}], cleaning: {links: 4}});
  assert.equal(text(".words"), "Nothing blocked here.");
  assert.equal(text("#blocked-count"), "0");
  assert.equal(total, 0);
  assert.match(text(".also"), /4 tracking links cleaned/);
  assert.equal(find(".address"), null);
  assert.deepEqual(rows.map(r => r.text), ["Also: tracking links cleaned4"]);
  const counts = summary({feedback: "counts", counts: {links: 4}});
  assert.equal(counts.text(".words"), "Nothing blocked here.");
  assert.equal(counts.total, 0);
});

test("a paused site says so, keeps the dangerous-site promise and shows no headline count", () => {
  const {find, text} = summary({paused: Date.now() + 60000, blocked: [{host: "ads.example", list: "easylist", count: 2}]});
  assert.match(text(".words"), /^Paused until \d\d:\d\d\.$/);
  assert.equal(text(".lede"), "Dangerous sites are still blocked.");
  assert.ok(find("#blocked-count").hidden);
});

test("badge-only feedback says a turned-off site is off, never that Flypaper is on", () => {
  const {find, total, title} = summary({feedback: "badge", paused: Date.now() + 60000});
  assert.match(find(".badge-only").textContent, /^Paused until \d\d:\d\d\./);
  assert.doesNotMatch(find(".badge-only").textContent, /is on here|toolbar/i);
  assert.ok(find("#blocked-count").hidden);
  assert.equal(total, null);
  assert.equal(title, "Your rules");
});

test("counts-only feedback totals matching lists without identifying hosts", () => {
  const {find, text, total, rows} = summary({feedback: "counts", counts: {easylist: 2, threats: 1}});
  assert.equal(text("#blocked-count"), "3");
  assert.equal(total, 3);
  assert.equal(find(".address"), null);
  assert.deepEqual(rows.map(r => [r.text, r.state]), [["threats1", "threat"], ["easylist2", undefined]]);
});

test("warning counts distinct hosts separately from the number of matches", () => {
  const {text, rows} = summary({blocked: [
    {host: "first.example", list: "threats", count: 1},
    {host: "first.example", list: "threats", count: 2},
    {host: "second.example", list: "threats", count: 3},
  ]});
  assert.equal(text(".words"), "We stopped 2 dangerous addresses.");
  assert.equal(text(".address"), "first.example and 1 more");
  assert.equal(text("#blocked-count"), "6");
  assert.deepEqual(rows.map(r => r.count), ["3", "3"]);
});

test("the headline and the list count the same unit, even for repeated hosts", () => {
  const {text, title, rows} = summary({blocked: [
    {host: "pixel.example", list: "trackers", count: 8},
    {host: "ads.example", list: "easylist", count: 3},
  ]});
  assert.equal(text(".big"), "11");
  assert.equal(text(".words"), "things blocked here.");
  assert.equal(title, "11 things blocked");
  assert.equal(rows.reduce((n, r) => n + Number(r.count), 0), 11);
});

test("temporary access stays reachable even when no activity count is available", () => {
  for (const feedback of ["badge", "counts", "debug"]) {
    const {find, text, opened} = summary({feedback, counts: {}, blocked: [], exceptions: [{msLeft: 8000}, {msLeft: 0}]});
    assert.match(text(".allowed"), /1 address is allowed/);
    userClick(find(".see-all"));
    assert.ok(opened());
  }
});

test("a personal rule never supplies evidence of tracking or a company", () => {
  const {find, text, rows} = summary({blocked: [{host: "static.criteo.net", list: "user", count: 1}]});
  assert.equal(text(".big"), "1");
  assert.equal(find(".lede"), null);
  assert.deepEqual(rows.map(r => r.text), ["Other addressesA broad block list or your own rule1"]);
});

test("a full log reports recorded matches as a lower bound", () => {
  const {text} = summary({blocked: Array.from({length: 100}, (_, i) => ({host: `item${i}.example`, list: "user", count: 2}))});
  assert.equal(text(".words"), "or more things blocked here.");
  assert.equal(text(".big"), "200");
});

test("short of room the picture goes first, then the second sentence, and a second pass agrees", () => {
  const {document, EGSummary} = load();
  const box = document.createElement("div");
  const art = document.createElement("div"), lede = document.createElement("p");
  art.className = "answer-art"; lede.className = "lede";
  box.append(art, lede);
  const height = () => 400 + (art.hidden ? 0 : 100) + (lede.hidden ? 0 : 40);
  for (const [room, artHidden, ledeHidden] of [[560, false, false], [450, true, false], [420, true, true]]) {
    const main = {get scrollHeight() { return height(); }, clientHeight: room};
    for (let pass = 0; pass < 2; pass++) {
      EGSummary.fit(box, main);
      assert.deepEqual([Boolean(art.hidden), Boolean(lede.hidden)], [artHidden, ledeHidden], `${room}px pass ${pass}`);
    }
  }
});
