// page-hygiene.js: window.name does not cross sites, and a page's own leaky meta referrer is rewritten.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
require("../../browser/core/psl-data.js");
const hosts = require("../../browser/core/hosts.js");
require("../../browser/page-hygiene.js");
const {EGPageHygiene: H} = globalThis;
const siteOf = (h) => hosts.siteOf(h);

const win = ({name = "lab:42", referrer = "", url = "https://site-b.example/x", length = 2, framed = false} = {}) => {
  const w = {name, history: {length}, document: {referrer}, location: {href: url}};
  w.top = framed ? {} : w;
  return w;
};

test("window.name is cleared after a cross-site navigation or one from nowhere", () => {
  for (const referrer of ["https://site-a.example/page", ""]) for (const length of [1, 2]) {
    const w = win({referrer, length});
    assert.equal(H.clearName(w, siteOf), true);
    assert.equal(w.name, "");
  }
});

test("window.name is kept within a site including a first-page popup, and in frames", () => {
  const cases = [win({referrer: "https://www.site-b.example/a"}), win({length: 1, referrer: "https://site-b.example/opener"}), win({framed: true}), win({name: ""})];
  for (const w of cases) { const before = w.name; assert.equal(H.clearName(w, siteOf), false); assert.equal(w.name, before); }
});

test("a leaky meta referrer becomes strict-origin-when-cross-origin; others are left alone", () => {
  const meta = (name, content) => { const a = {name, content}; return {nodeName: "META", getAttribute: (k) => a[k], setAttribute: (k, v) => { a[k] = v; }, a}; };
  for (const v of ["unsafe-url", "UNSAFE-URL", " always ", "no-referrer-when-downgrade", "origin-when-cross-origin"]) {
    const m = meta("referrer", v);
    assert.equal(H.fixMeta(m), true, v);
    assert.equal(m.a.content, H.SAFE);
  }
  for (const [n, v] of [["referrer", "no-referrer"], ["referrer", "same-origin"], ["referrer", "strict-origin"], ["description", "unsafe-url"]]) {
    const m = meta(n, v);
    assert.equal(H.fixMeta(m), false);
    assert.equal(m.a.content, v);
  }
});

test("frame meta hygiene starts without the top-frame PSL and host helpers", () => {
  const attrs = {name: "referrer", content: "unsafe-url"};
  const meta = {nodeName: "META", getAttribute: k => attrs[k], setAttribute: (k, v) => { attrs[k] = v; }};
  const document = {querySelectorAll: () => [meta]};
  let watched;
  const frame = {document, top: {}, name: "functional-frame", MutationObserver: class { observe(doc) { watched = doc; } }};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../../browser/page-hygiene.js"), "utf8"), frame);
  assert.equal(attrs.content, "strict-origin-when-cross-origin");
  assert.equal(watched, document);
  assert.equal(frame.name, "functional-frame");
  assert.equal(frame.EGHosts, undefined);
});

test("one observer delivery scans only populated outer branches while protecting dynamic and direct referrer tags", () => {
  let receive, scans = 0;
  const doc = {querySelectorAll: () => []};
  const ctx = {document: doc, top: {}, MutationObserver: class { constructor(fn) { receive = fn; } observe() {} }};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../../browser/page-hygiene.js"), "utf8"), ctx);
  const meta = () => ({nodeName: "META", name: "referrer", content: "unsafe-url", getAttribute(k) { return this[k]; },
    setAttribute(k, v) { this[k] = v; }});
  const nested = meta(), direct = meta(), changed = meta();
  let parent = null;
  const records = [];
  for (let i = 0; i < 500; i++) {
    const node = {nodeName: "DIV", firstElementChild: {}, parentElement: parent, querySelectorAll() { scans++; return [nested]; }};
    records.push({type: "childList", addedNodes: [node]});
    parent = node;
  }
  records.push({type: "childList", addedNodes: [direct, {nodeName: "SPAN", querySelectorAll() { scans++; return []; }}]});
  records.push({type: "attributes", target: changed});
  receive(records);
  assert.equal(scans, 1);
  for (const m of [direct, nested, changed]) assert.equal(m.content, H.SAFE);
});
