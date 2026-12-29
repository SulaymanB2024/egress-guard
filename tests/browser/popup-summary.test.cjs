"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const {Document, userClick} = require("./dom-stub.cjs");

function summary(state) {
  const document = new Document(), context = vm.createContext({document});
  for (const file of ["core/companies.js", "popup-summary.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../../browser", file), "utf8"), context);
  }
  const box = document.createElement("div");
  let opened = false;
  context.EGSummary.render(box, {state: {site: "page.example", feedback: "debug", ...state},
    sums: state.counts, labelOf: id => id, open: () => { opened = true; }});
  return {find: selector => box.querySelector(selector), opened: () => opened};
}

test("a threat-only log reports matches, never an empty page", () => {
  const {find, opened} = summary({blocked: [{host: "flagged.example", list: "threats", count: 3}]});
  assert.equal(find(".big").textContent, "3");
  assert.equal(find(".words").textContent, "caught on this page");
  assert.match(find(".threat-callout").textContent, /flagged\.example/);
  assert.equal(find("#blocked-count").textContent, "3");
  userClick(find(".see-all"));
  assert.ok(opened());
});

test("a listed subdomain cannot implicate its sibling or absorb that sibling's count", () => {
  const {find} = summary({blocked: [
    {host: "ads.publisher.example", list: "easylist", count: 2},
    {host: "flagged.publisher.example", list: "threats", count: 1},
  ]});
  assert.match(find(".threat-callout").textContent, /flagged\.publisher\.example/);
  assert.equal(find(".count").textContent, "2");
  assert.equal(find("#blocked-count").textContent, "3");
});

test("an empty log describes the observation without claiming there was nothing to block", () => {
  const {find} = summary({blocked: [], cleaning: {links: 1}});
  assert.equal(find(".answer").textContent, "Nothing caught on this page.");
  assert.match(find(".also").textContent, /1 tracking link cleaned/);
  assert.equal(find(".see-all"), null);
});

test("badge-only feedback cannot promise protection while paused", () => {
  const {find} = summary({feedback: "badge", paused: Date.now() + 60000});
  assert.doesNotMatch(find(".badge-only").textContent, /blocking is on/i);
  assert.match(find(".badge-only").textContent, /toolbar/i);
  assert.ok(find("#blocked-count").hidden);
});

test("counts-only feedback still totals all matching lists without identifying hosts", () => {
  const {find} = summary({feedback: "counts", counts: {easylist: 2, threats: 1}});
  assert.equal(find("#blocked-count").textContent, "3");
  assert.equal(find(".company"), null);
});

test("warning counts distinct hosts separately from the number of matches", () => {
  const {find} = summary({blocked: [
    {host: "first.example", list: "threats", count: 1},
    {host: "first.example", list: "threats", count: 2},
    {host: "second.example", list: "threats", count: 3},
  ]});
  assert.equal(find(".big").textContent, "6");
  assert.match(find(".threat-callout").textContent, /2 addresses are/);
});


test("the headline and activity list count the same unit, even for repeated hosts", () => {
  const {find, opened} = summary({blocked: [
    {host:"pixel.example",list:"trackers",count:8},
    {host:"ads.example",list:"easylist",count:3}
  ]});
  assert.equal(find(".big").textContent,"11");
  assert.equal(find(".words").textContent,"caught on this page");
  assert.equal(find(".see-all").textContent,"See what was caught");
  userClick(find(".see-all"));
  assert.ok(opened());
});

test("temporary access stays reachable even when no activity count is available", () => {
  for (const feedback of ["badge","counts","debug"]) {
    const {find,opened} = summary({feedback, counts:{},blocked:[],exceptions:[{msLeft:8000},{msLeft:0}]});
    assert.match(find(".allowed").textContent,/1 address is allowed/);
    userClick(find(".see-all"));
    assert.ok(opened());
  }
});

test("a personal rule never supplies evidence of tracking", () => {
  const {find}=summary({blocked:[{host:"page.example",list:"user",count:1}]});
  assert.equal(find(".company"),null);
  assert.equal(find(".split"),null);
  assert.equal(find(".big").textContent,"1");
});

test("a full log reports recorded matches only", () => {
  const {find}=summary({blocked:Array.from({length:100},(_,i)=>({host:"item"+i+".example",list:"user",count:2}))});
  assert.equal(find(".words").textContent,"or more caught on this page");
  assert.equal(find(".big").textContent,"200");
});

test("redirects and repeat hits are matches, not distinct blocks", () => {
  for (const count of [1, 4]) {
    for (const state of [{feedback:"counts", counts:{links:count}},
      {blocked:[{host:"redirect.example",list:"links",count}]}]) {
      const {find}=summary(state);
      assert.equal(find(".words").textContent, "caught on this page", "never calls a cleaned redirect a block");
      assert.equal(find(".big").textContent, String(count));
      assert.equal(find(".company"), null);
    }
  }
});

test("fitting twice gives the same view: a row that did not fit stays out", () => {
  const document = new Document();
  const context = vm.createContext({document});
  for (const file of ["core/companies.js", "popup-summary.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../../browser", file), "utf8"), context);
  }
  const box = document.createElement("div");
  context.EGSummary.render(box, {state: {site: "page.example", feedback: "debug", blocked: [
    {host: "flagged.example", list: "threats", count: 1}, {host: "static.criteo.net", list: "easylist", count: 3}]}, open() {}});
  // 420 px of fixed content, a 32 px label and a 44 px row in 472 px of room: the row fits only while its label is hidden.
  const shown = (selector) => { const n = box.querySelector(selector); return n && !n.hidden ? 1 : 0; };
  const height = () => 420 + 32 * shown(".who-label") + 44 * shown(".company");
  const main = {get scrollHeight() { return height(); }, get clientHeight() { return Math.min(476, height()); }};
  // The stub keeps no body and no dataset; fit() needs both.
  Object.defineProperty(document, "body", {value: {getBoundingClientRect: () => ({height: main.clientHeight + 108})}});
  for (const selector of [".company", ".kinds-line"]) Object.defineProperty(box.querySelector(selector), "dataset", {value: {}});
  for (let pass = 0; pass < 3; pass++) {
    context.EGSummary.fit(box, main);
    assert.equal(shown(".company"), 0, `pass ${pass}`);
    assert.equal(shown(".who-label"), 0, `pass ${pass}`);
  }
});
