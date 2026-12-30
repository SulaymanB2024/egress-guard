"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const root = path.join(__dirname, "../..");
const load = (files, globals = {}) => {
  const ctx = vm.createContext({URL, console, Promise, Map, setTimeout, clearTimeout, ...globals});
  for (const file of files) vm.runInContext(fs.readFileSync(path.join(root, "browser", file), "utf8"), ctx, {filename: file});
  return ctx;
};
const event = () => { const fns = []; return {addListener: (fn) => fns.push(fn), fire: (...a) => Promise.all(fns.map((f) => f(...a)))}; };

// ---- worker/optional.js ----
test("an optional permission is requested before anything is awaited, and a refusal without a click falls back to what is held", async () => {
  const {EGWorkerOptional: O} = load(["worker/optional.js"]);
  const asked = [];
  const chromeWith = (request, held) => ({permissions: {request: (p) => { asked.push(p.permissions.join()); return request(); }, contains: async () => held}});
  const pending = O.ask(chromeWith(async () => true, false), O.COPY);
  assert.deepEqual(asked, ["offscreen,clipboardWrite"], "requested in the same turn");
  assert.equal(await pending, true);
  assert.equal(await O.ask(chromeWith(async () => false, false), O.CLEAR), false, "declined");
  const noClick = async () => { throw new Error("must be called during a user gesture"); };
  assert.equal(await O.ask(chromeWith(noClick, true), O.CLEAR), true, "already granted");
  assert.equal(await O.ask(chromeWith(noClick, false), O.CLEAR), false);
  assert.equal(await O.ask({}, O.CLEAR), true, "a browser without the permissions API decides at the call itself");
});

test("Copy clean link does nothing when its permissions are declined, and works in the same click when allowed", async () => {
  for (const allowed of [false, true]) {
    const sent = [], clicked = event();
    const chrome = {
      permissions: {request: async () => { if (allowed) chrome.offscreen = {createDocument: async () => {}, closeDocument: async () => {}}; return allowed; }, contains: async () => false},
      runtime: {onInstalled: event(), sendMessage: async (m) => { sent.push(m.text); return {ok: true}; }},
      contextMenus: {removeAll: () => {}, onClicked: clicked},
    };
    const ctx = load(["worker/optional.js", "worker/copy-link.js"]);
    ctx.EGWorkerCopyLink.create({chrome, hosts: {hostOfUrl: () => null}});
    await clicked.fire({menuItemId: "eg-copy-clean", linkUrl: "https://shop.example/p", pageUrl: "https://a.example/"});
    await new Promise(setImmediate);
    assert.deepEqual(sent, allowed ? ["https://shop.example/p"] : []);
  }
});

// ---- worker/match-log.js ----
function matchLog({rules = {}, tabUrl = "https://news.example/a"} = {}) {
  const asked = [], matched = [];
  const chrome = {
    declarativeNetRequest: {testMatchOutcome: async (q) => { asked.push(JSON.parse(JSON.stringify(q))); return {matchedRules: rules[q.url] ? [rules[q.url]] : []}; }},
    webRequest: {onErrorOccurred: event(), onBeforeRedirect: event()},
    webNavigation: {onCommitted: event()},
    tabs: {get: async () => ({url: tabUrl}), onRemoved: event()},
  };
  const ctx = load(["worker/match-log.js"]);
  const log = ctx.EGWorkerMatchLog.create({chrome, onMatched: async ({request, rule, gone}) => { matched.push(`${request.url} ${rule.rulesetId}${gone ? " gone" : ""}`); return rule.rulesetId; }});
  const blocked = (over = {}) => ({requestId: "1", tabId: 1, url: "https://t.example/a.js", type: "script", method: "GET", initiator: "https://news.example", error: "net::ERR_BLOCKED_BY_CLIENT", ...over});
  return {chrome, log, asked, matched, blocked};
}

test("a blocked request is looked up once with its own details, however many listeners ask", async () => {
  const w = matchLog({rules: {"https://t.example/a.js": {ruleId: 1, rulesetId: "trackers"}}});
  const d = w.blocked();
  await w.chrome.webRequest.onErrorOccurred.fire(d);
  assert.equal(await w.log.listFor(d), "trackers");
  assert.deepEqual(w.matched, ["https://t.example/a.js trackers"]);
  assert.deepEqual(w.asked, [{url: d.url, type: "script", tabId: 1, initiator: "https://news.example", topUrl: "https://news.example/a", method: "get"}]);
});

test("the top-level address follows the committed page; other failures and requests outside tabs are ignored", async () => {
  const w = matchLog();
  await w.chrome.webNavigation.onCommitted.fire({tabId: 1, frameId: 0, url: "https://second.example/"});
  await w.chrome.webNavigation.onCommitted.fire({tabId: 1, frameId: 7, url: "https://frame.example/"});
  await w.log.listFor(w.blocked({requestId: "2", initiator: "null"}));
  assert.equal(w.asked[0].topUrl, "https://second.example/");
  assert.equal("initiator" in w.asked[0], false, "an opaque origin is not a web address");
  await w.log.listFor(w.blocked({requestId: "3", error: "net::ERR_FAILED"}));
  await w.log.listFor(w.blocked({requestId: "4", tabId: -1}));
  assert.equal(w.asked.length, 1);
});

test("a rule's redirect is looked up; a site's own redirect and an HTTPS upgrade are not; the request can still be blocked after it", async () => {
  const w = matchLog({rules: {"https://a.example/?utm_source=x": {ruleId: 1, rulesetId: "params"}, "https://a.example/": {ruleId: 2, rulesetId: "trackers"}}});
  const redirect = (over) => w.chrome.webRequest.onBeforeRedirect.fire({requestId: "9", tabId: 1, type: "image", method: "GET", url: "https://a.example/?utm_source=x", redirectUrl: "https://a.example/",
    statusCode: 307, statusLine: "HTTP/1.1 307 Internal Redirect", ...over});
  await redirect({statusCode: 302, statusLine: "HTTP/1.1 302 Found"});
  await redirect({url: "http://a.example/", redirectUrl: "https://a.example/"});
  assert.equal(w.asked.length, 0);
  await redirect({});
  await w.chrome.webRequest.onErrorOccurred.fire(w.blocked({requestId: "9", url: "https://a.example/", type: "image"}));
  await redirect({url: "https://b.example/ga.js", redirectUrl: "chrome-extension://abc/surrogates/ga.js", statusLine: ""});
  assert.deepEqual(w.matched, ["https://a.example/?utm_source=x params", "https://a.example/ trackers"]);
  assert.equal(w.asked.length, 3);
});

test("a page retrying one blocked address is asked about once, every retry still counts, and a new page asks again", async () => {
  const w = matchLog({rules: {"https://t.example/a.js": {ruleId: 1, rulesetId: "trackers"}}});
  for (let i = 0; i < 50; i++) await w.log.listFor(w.blocked({requestId: `r${i}`}));
  assert.equal(w.asked.length, 1);
  assert.equal(w.matched.length, 50);
  await w.log.listFor(w.blocked({requestId: "other", type: "image"}));
  assert.equal(w.asked.length, 2, "another kind of request may meet another rule");
  await w.chrome.webNavigation.onCommitted.fire({tabId: 1, frameId: 0, url: "https://second.example/"});
  await w.log.listFor(w.blocked({requestId: "next"}));
  assert.equal(w.asked.length, 3);
});

test("an answer that arrives after the tab opened another page is marked, so it stays out of that page's log", async () => {
  const w = matchLog({rules: {"https://t.example/a.js": {ruleId: 1, rulesetId: "trackers"}}});
  const pending = w.log.listFor(w.blocked());
  await w.chrome.webNavigation.onCommitted.fire({tabId: 1, frameId: 0, url: "https://second.example/"});
  assert.equal(await pending, "trackers", "learning still gets the list");
  assert.deepEqual(w.matched, ["https://t.example/a.js trackers gone"]);
});

test("without testMatchOutcome (a packed build) nothing is reported", async () => {
  const ctx = load(["worker/match-log.js"]);
  const log = ctx.EGWorkerMatchLog.create({chrome: {declarativeNetRequest: {}, webRequest: {onErrorOccurred: event(), onBeforeRedirect: event()}}, onMatched: async () => "x"});
  assert.equal(log.available, false);
  assert.equal(await log.listFor({error: "net::ERR_BLOCKED_BY_CLIENT", requestId: "1", tabId: 1}), null);
});
