"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const params = require("../../browser/core/params.js");
const policy = require("../../browser/core/param-policy.js");
const {content, vm, read, settle, parseHTML} = require("./support/content-harness.cjs");
// A clearly synthetic opaque route, with enough distinct characters to
// exercise the non-hex identifier classifier.
const token = "Example-ABC-123-456";
const origin = "https://publisher.example";
const message = (until, url = origin) => ({type: "compatibility-changed", compatibilityOrigin: url,
  compatibilityHost: new URL(url).hostname, compatibilityUntil: until});
const feed = '<article id="paid" class="card"><span>Sponsored</span><a href="/product">A useful product from a paid advertiser</a></article>' +
  '<article class="card"><h2>A story</h2><a href="/news">An ordinary article about online advertising</a></article>' +
  '<div id="manual" class="manual">My hidden card</div>';

test("meeting credentials, opaque routes and pagination survive unknown-token cleaning", () => {
  const clean = url => params.clean(params.cleanUnknownCrossSite(url, "publisher.example", host => host)).url;
  for (const key of ["pwd", "passcode", "resid", "meetingId", "joinCode", "thread_id", "driveId", "groupId", "redirectUrl",
    "actionCode", "account_id", "transactionId", "transferId", "requisitionId", "calendarId", "responseId", "cursor", "base", "head"]) {
    const href = "https://example.org/view?" + key + "=" + token + "&q=a%2Bb&x=1";
    assert.equal(clean(href + "&fbclid=abc&custom_visitor=" + token + "#here"), href + "#here", key);
    assert.equal(params.unknownName(key), false);
  }
  assert.equal(clean("https://example.org/view?novel_uid=" + token), "https://example.org/view");
});

test("single-key policy lookup agrees with the complete per-host decision", () => {
  const group = (names, include = [], exclude = [], excludeLabels = [], excludeLabelPrefixes = []) =>
    ({names, include, exclude, excludeLabels, excludeLabelPrefixes});
  const data = {schema: 1, generated: true, disabled: false, groups: [
    group(["alpha", "duplicate"], [], ["keep.example"]), group(["duplicate"], ["keep.example"]),
    group(["beta"], ["example"], ["skip.example"], ["account"], ["pay"]), group(["MiXeD"], ["docs.example"]),
  ]};
  const ready = policy.prepare(data);
  for (const host of ["docs.example", "account.docs.example", "PAYments.example.", "keep.example", "skip.example", "bad host"]) {
    const legacy = policy.namesFor(host, data);
    for (const name of ["alpha", "duplicate", "beta", "MiXeD", "mixed", "absent"]) {
      assert.equal(ready.matches(host, name), legacy.has(name), host + " " + name);
    }
  }
});

test("temporary repair is exact HTTPS top-origin only, expires, and preserves user rules", async () => {
  const p = await content({markup: feed, generic: true, rules: [{id: "user", kind: "cosmetic", selector: "div.manual"}]});
  vm.runInContext("globalThis.top = globalThis", p.ctx);
  p.t.flush();
  assert.equal(p.hidden("paid"), true);
  assert.equal(p.hidden("manual"), true);
  const now = p.t.Date.now();
  for (const url of ["https://sub.publisher.example", "https://publisher.example:444", "http://publisher.example"]) {
    assert.equal((await p.send(message(now + 600000, url))).ok, false);
  }
  for (const invalid of [now - 1, now + 600001, "1100000", Infinity, -1]) assert.equal((await p.send(message(invalid))).ok, false);
  vm.runInContext("globalThis.top = {}", p.ctx);
  assert.equal((await p.send(message(now + 1000))).ok, false);
  vm.runInContext("globalThis.top = globalThis", p.ctx);
  assert.equal((await p.send(message(now + 600000))).ok, true);
  assert.equal(p.hidden("paid"), false);
  assert.equal(p.hidden("manual"), true);
  assert.equal(p.api.status().generic.wanted, true);
  p.t.advance(599999);
  assert.equal(p.api.compatibilityActive(), true);
  p.t.advance(1); p.t.flush();
  assert.equal(p.api.compatibilityActive(), false);
  assert.equal(p.hidden("paid"), true);
  assert.equal(p.hidden("manual"), true);
});

test("a cached page needs fresh worker confirmation and a late reply cannot override undo", async () => {
  const events = {}, pending = [];
  let receive;
  const ctx = vm.createContext({
    document: parseHTML("<html><head></head><body></body></html>"), URL, Date, console,
    setTimeout: () => 0, clearTimeout() {}, location: {href: origin + "/a", hostname: "publisher.example"},
    addEventListener(type, fn) { (events[type] ??= []).push(fn); },
    chrome: {runtime: {id: "internal", getManifest: () => ({}), onMessage: {addListener(fn) { receive = fn; }},
      sendMessage: m => m.type === "guard-config" ? new Promise(resolve => pending.push(resolve)) : Promise.resolve({rules: []})}}
  });
  vm.runInContext("globalThis.top = globalThis", ctx);
  for (const file of ["core/selectors.js", "core/picker.js", "content.js"]) vm.runInContext(read("browser/" + file), ctx);
  const fire = type => (events[type] || []).forEach(fn => fn({persisted: true, isTrusted: true}));
  const api = ctx.__EGCosmetic;
  await api.ready;
  const grant = message(Date.now() + 500000);
  api.initialCompatibility(grant);
  assert.equal(api.compatibilityActive(), true);
  fire("pagehide");
  assert.equal(api.compatibilityActive(), false);
  fire("pageshow");
  api.initialCompatibility(grant);
  assert.equal(api.compatibilityActive(), false, "old boot reply cannot restore after navigation");
  pending.shift()(grant);
  await settle();
  assert.equal(api.compatibilityActive(), true, "a same-origin return may resume the original expiry");
  fire("pagehide");
  fire("pageshow");
  pending.shift()({});
  await settle();
  assert.equal(api.compatibilityActive(), false, "a cancelled repair stays off");
  fire("pagehide");
  fire("pageshow");
  receive(message(0), {id: "internal"}, reply => assert.equal(reply.ok, true));
  pending.shift()(grant);
  await settle();
  assert.equal(api.compatibilityActive(), false, "a late reply loses to Undo");
});

test("only the extension worker can enable repair and a stale startup reply cannot undo an explicit stop", async () => {
  const doc = parseHTML("<html><head></head><body><p>Page</p></body></html>");
  const listeners = [], start = {}, timers = new Map();
  const chrome = {runtime: {id: "internal", getManifest: () => ({}), onMessage: {addListener(fn) { listeners.push(fn); }},
    sendMessage: m => ["page-rules", "guard-config"].includes(m.type) ? new Promise(resolve => { start[m.type] = resolve; }) :
      Promise.resolve({ok: true, on: m.on})}};
  const ctx = vm.createContext({document: doc, URL, Date, console, chrome,
    setTimeout: (fn, ms) => { timers.set(fn, ms); return fn; }, clearTimeout: fn => timers.delete(fn),
    location: {href: origin + "/view", hostname: "publisher.example"}, addEventListener() {}});
  vm.runInContext("globalThis.top = globalThis", ctx);
  for (const file of ["core/psl-data.js", "core/hosts.js", "core/selectors.js", "core/picker.js", "content.js", "core/links.js", "core/params.js", "page-guard.js"]) {
    vm.runInContext(read("browser/" + file), ctx, {filename: file});
  }
  const good = {id: "internal", url: "chrome-extension://internal/background.js"};
  const send = (msg, sender = good) => {
    const replies = [];
    for (const fn of listeners) fn(msg, sender, reply => replies.push(reply));
    return replies;
  };
  const grant = message(Date.now() + 500000);
  for (const bad of [{}, {id: "other"}, {...good, tab: {id: 1}}, {...good, url: "https://publisher.example/"}]) {
    assert.deepEqual(send(grant, bad), []);
    assert.equal(ctx.__EGCosmetic.compatibilityActive(), false);
  }
  const href = "https://shop.example/path?novel_uid=" + token + "&fbclid=click";
  const cleaned = () => ctx.__EGPageGuard.cleanHref({href});
  assert.equal(cleaned(), "https://shop.example/path");
  const replies = send(grant);
  assert.equal(replies.length, 1);
  assert.equal(replies[0].ok, true);
  assert.equal(cleaned(), "https://shop.example/path?novel_uid=" + token, "known tracking removal stays on");
  ctx.location.href = origin + "/next";
  assert.equal(ctx.__EGCosmetic.compatibilityActive(), true);
  ctx.location.href = "https://sub.publisher.example/next";
  assert.equal(ctx.__EGCosmetic.compatibilityActive(), false);
  ctx.location.href = origin + "/next";
  assert.equal(ctx.__EGCosmetic.compatibilityActive(), false);
  assert.equal(send(grant)[0].ok, true);
  assert.equal(send(message(0))[0].ok, true);
  start["guard-config"]({...grant, clean: true, mode: "standard"});
  start["page-rules"]({...grant, site: "publisher.example", rules: []});
  await ctx.__EGCosmetic.ready; await settle();
  assert.equal(ctx.__EGCosmetic.compatibilityActive(), false);
  assert.equal(cleaned(), "https://shop.example/path");
});
