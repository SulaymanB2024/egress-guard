// The consent automation runs only where a prompt is likely: a site its rules name, a consent vendor's script or frame,
// or a cookie/consent element consent-guard.js saw. Every top-level page still gets its record and stored-choice read-back.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
require("../../browser/core/psl-data.js");
const hosts = require("../../browser/core/hosts.js");
require("../../browser/worker/consent.js");
const {EGWorkerConsent: W} = globalThis;
const RULES = JSON.parse(fs.readFileSync(path.join(__dirname, "../../browser/vendor/autoconsent/compact-rules.json"), "utf8"));

function fake({off = false, paused = []} = {}) {
  const event = () => { const fns = []; return {addListener: (fn, filter) => fns.push({fn, filter}), fns, fire: (d) => fns.forEach(({fn}) => fn(d))}; };
  const session = {}, local = off ? {[W.KEY]: {off: true}} : {}, calls = [];
  const C = {
    runtime: {id: "eg"},
    storage: {local: {get: async (k) => ({[k]: local[k]}), set: async (o) => Object.assign(local, o)},
      session: {get: async (k) => ({[k]: session[k]}), set: async (o) => Object.assign(session, o), remove: async (k) => { delete session[k]; }}},
    tabs: {onRemoved: event(), sendMessage: async () => {}},
    webNavigation: {onCommitted: event()},
    webRequest: {onBeforeRequest: event()},
    scripting: {executeScript: async (opts) => { calls.push(opts); return [{result: !opts.files}]; }},
  };
  globalThis.fetch = async () => ({json: async () => RULES});
  const api = W.create({chrome: C, hosts, whenReady: async () => {}, ownUrl: "chrome-extension://eg/", autoconsent: {filterCompactRules: () => ({})},
    verify: null, isPaused: (site) => paused.includes(site), onOutcome: () => {}});
  const settle = () => new Promise((r) => setTimeout(r, 20));
  const bundles = () => calls.filter((c) => c.files && c.files.includes(W.BUNDLE));
  return {C, api, session, calls, bundles, settle};
}
const siteRuleUrl = "https://www.dropbox.com/home";

test("a page no rule names and with no consent vendor gets no automation, but still its record and read-back", async () => {
  const f = fake();
  f.C.webNavigation.onCommitted.fire({tabId: 4, frameId: 0, documentId: "d1", url: "https://plain.example/article"});
  await f.settle();
  assert.equal(f.bundles().length, 0);
  assert.equal(f.session["consent:4"].state, "watching");
});

test("a site a rule names, a consent vendor's frame and a vendor script each get the automation once", async () => {
  const f = fake();
  f.C.webNavigation.onCommitted.fire({tabId: 4, frameId: 0, documentId: "d1", url: siteRuleUrl});
  f.C.webNavigation.onCommitted.fire({tabId: 4, frameId: 7, documentId: "d2", url: "https://cdn.privacy-mgmt.com/index.html?message_id=1"});
  f.C.webRequest.onBeforeRequest.fire({tabId: 5, frameId: 0, documentId: "d3", initiator: "https://news.example", url: "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"});
  f.C.webRequest.onBeforeRequest.fire({tabId: 5, frameId: 0, documentId: "d3", initiator: "https://news.example", url: "https://cdn.cookielaw.org/consent/x.json"});
  await f.settle();
  assert.deepEqual(f.bundles().map((c) => c.target.documentIds[0]).sort(), ["d1", "d2", "d3"]);
  assert.ok(f.bundles().every((c) => c.injectImmediately === true));
  const filter = f.C.webRequest.onBeforeRequest.fns[0].filter;
  assert.deepEqual(filter.types, ["script", "xmlhttprequest"]);
  assert.ok(filter.urls.includes("*://*.cookielaw.org/*"));
});

test("consent-guard's signal injects into that frame once; a page that already has it is not given a second copy", async () => {
  const f = fake();
  const sender = {id: "eg", tab: {id: 9}, frameId: 0, documentId: "d9", url: "https://shop.example/"};
  await f.api.handle({type: "eg-consent-likely"}, sender);
  await f.api.handle({type: "eg-consent-likely"}, sender);
  assert.equal(f.bundles().length, 1);
  // After a worker restart the page-side flag answers false, so the bundle is not run twice.
  const g = fake();
  g.C.scripting.executeScript = async (opts) => { g.calls.push(opts); return [{result: false}]; };
  await g.api.handle({type: "eg-consent-likely"}, sender);
  assert.equal(g.bundles().length, 0);
});

test("switched off, or the site paused: nothing is injected", async () => {
  const off = fake({off: true});
  off.C.webNavigation.onCommitted.fire({tabId: 4, frameId: 0, documentId: "d1", url: siteRuleUrl});
  await off.settle();
  assert.equal(off.bundles().length, 0);
  assert.equal(off.session["consent:4"].state, "off");
  const paused = fake({paused: ["dropbox.com"]});
  paused.C.webNavigation.onCommitted.fire({tabId: 4, frameId: 0, documentId: "d1", url: siteRuleUrl});
  await paused.settle();
  assert.equal(paused.bundles().length, 0);
});

test("the rule index names sites from literal hosts, (a|b) groups and stems, and is cheap to build", () => {
  const started = Date.now();
  const index = W.ruleSites(RULES, hosts);
  assert.ok(Date.now() - started < 200);
  for (const site of ["dropbox.com", "coinbase.com", "figma.com", "envoyair.com", "psaairlines.com"]) assert.ok(index.sites.has(site), site);
  assert.ok(index.stems.has("airbnb"));
  assert.ok(!index.sites.has("plain.example") && !index.sites.has("com"));
});
