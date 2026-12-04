// page-hygiene.js: window.name does not cross sites, and a page's own leaky meta referrer is rewritten.
const test = require("node:test");
const assert = require("node:assert/strict");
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
  for (const referrer of ["https://site-a.example/page", ""]) {
    const w = win({referrer});
    assert.equal(H.clearName(w, siteOf), true);
    assert.equal(w.name, "");
  }
});

test("window.name is kept within a site, on a tab's first page, and in frames", () => {
  const cases = [win({referrer: "https://www.site-b.example/a"}), win({length: 1}), win({framed: true}), win({name: ""})];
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
