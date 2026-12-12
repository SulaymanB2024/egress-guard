"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const params = require("../../browser/core/params.js");
const policy = require("../../browser/core/param-policy.js");
const {content, vm, read, settle, parseHTML} = require("./content-harness.cjs");
const token = "Ap9H2q_nXYkEw81Pz6M0u";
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
