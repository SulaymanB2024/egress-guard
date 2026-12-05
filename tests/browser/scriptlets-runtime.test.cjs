"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync(require.resolve("../../browser/page-scriptlets.js"), "utf8");
const install = vm.runInThisContext(source);
const rule = (name, ...args) => ({name, args});
const nativeJSON = JSON;

function fixture() {
  class Response extends globalThis.Response {
    json() { return super.json(); }
    clone() { return super.clone(); }
  }
  class XMLHttpRequest {
    constructor() { this.readyState = 0; this.responseType = ""; this.status = 0; this.responseURL = ""; this.raw = ""; this.type = "application/json"; }
    open(method, url) { this.readyState = 1; this.responseURL = new URL(url, "https://fixture.test/").href; this.status = 0; }
    load(raw, type = "application/json", state = 4) { this.raw = raw; this.readyState = state; this.type = type; this.status = 200; this.json = nativeJSON.parse(raw.startsWith("{") ? raw : "null"); }
    getResponseHeader(name) { return name === "content-type" ? this.type : null; }
    get responseText() { if (!["", "text"].includes(this.responseType)) throw new Error("InvalidStateError"); return this.raw; }
    get response() { return this.responseType === "json" ? this.json : this.responseText; }
  }
  const nativeCalls = [], responses = [];
  const env = {
    URL, Request, Response, Headers, TextDecoder, AbortSignal, XMLHttpRequest,
    location: {href: "https://fixture.test/article"}, JSON: {parse: JSON.parse, stringify: JSON.stringify},
    fetch(input, init) {
      nativeCalls.push([input, init]);
      return Promise.resolve(responses.shift());
    },
    document: {currentScript: null},
  };
  function response(url, body, headers = {"content-type": "application/json"}) {
    const r = new Response(body, {headers});
    Object.defineProperties(r, {url: {value: url}, type: {value: "basic"}});
    responses.push(r); return r;
  }
  return {env, nativeCalls, response};
}

test("the generated expression validates grammar in a compiler VM without installing globals or hooks", () => {
  const ctx = vm.createContext({URL});
  const validate = vm.runInContext(source, ctx);
  const before = Reflect.ownKeys(ctx).sort();
  const cases = [
    rule("set-constant", "adNamespace.disabled", "true"),
    rule("set-constant", "Object.prototype.ad", "false"),
    rule("set-constant", "document.cookie", "undefined"),
    rule("set-constant", "ads.state", "{ arbitrary: 1 }"),
    rule("abort-current-inline-script", "adNamespace", "/adblock/i"),
    rule("abort-current-inline-script", "adNamespace", ""),
    rule("abort-current-inline-script", "adNamespace", "/(adblock+)+$/"),
    rule("json-prune", "feed.[-].sponsoredData"),
    rule("json-prune", "feed.*"),
    rule("json-prune", "feed.__proto__.ad"),
    rule("json-prune", "feed.ads", "", "stack"),
    rule("json-prune-fetch-response", "ad", "", "propsToMatch", "url:/api/ads method:GET"),
    rule("json-prune-fetch-response", "ad", "", "propsToMatch", "method:POST"),
    rule("prevent-fetch", "method:GET"),
    rule("prevent-fetch", "/^/"),
    rule("prevent-fetch", "/ad.*tracker/"),
    rule("prevent-fetch", "url:ads.example.com", "emptyObj"),
    rule("prevent-fetch", "url:ads.example.com", "length:10"),
    rule("remove-attr", "class", "body"),
    rule("remove-attr", "disabled", "button"),
    rule("remove-class", "ad-wall", "", "stay"),
    rule("rewrite-hls", "https://fixture.test/video.m3u8"),
    rule("rewrite-hls", "/videoplayback/"),
  ];
  assert.deepEqual(Array.from(validate(cases, undefined, null, true), s => s.ok), [true, false, false, false, true, false, false, true, false, false, false, true, false, false, false, false, true, false, true, false, false, true, false]);
  assert.deepEqual(Reflect.ownKeys(ctx).sort(), before);
});

test("empty/unsupported specs and a protected page preserve native descriptor identities and no page global", () => {
  for (const specs of [[], [rule("unknown", "ad")], [rule("set-constant", "document.cookie", "undefined")]]) {
    const {env} = fixture();
    const before = Object.getOwnPropertyDescriptors(env), descriptors = Object.getOwnPropertyDescriptors(env.JSON);
    install(specs, env);
    assert.deepEqual(Object.getOwnPropertyDescriptors(env), before);
    assert.deepEqual(Object.getOwnPropertyDescriptors(env.JSON), descriptors);
  }
  const {env} = fixture();
  env.location.href = "https://accounts.fixture.test/login";
  const before = env.JSON.parse, fetch = env.fetch;
  install([rule("json-prune", "ads"), rule("prevent-fetch", "ads.example.com"), rule("set-constant", "adFlag", "false")], env);
  assert.equal(env.JSON.parse, before);
  assert.equal(env.fetch, fetch);
  assert.equal(Object.hasOwn(env, "adFlag"), false);
});

test("constant and abort traps work on future sibling objects and keep independent original state", () => {
  const {env} = fixture();
  const getter = () => 9;
  Object.defineProperty(env, "nativeLike", {get: getter, configurable: true});
  Object.defineProperty(env, "locked", {value: 1});
  install([
    rule("set-constant", "adNamespace.flag", "false"),
    rule("set-constant", "adNamespace.live", "true"),
    rule("abort-on-property-read", "adNamespace.detect"),
    rule("abort-on-property-write", "adNamespace.wall"),
    rule("set-constant", "adNamespace.noop", "noopFunc"),
    rule("set-constant", "nativeLike", "null"),
    rule("set-constant", "locked", "0"),
  ], env);
  env.adNamespace = {flag: true, live: false, detect: 1, wall: 8, other: 1};
  assert.equal(env.adNamespace.flag, false);
  assert.equal(env.adNamespace.live, true);
  env.adNamespace.flag = true;
  assert.equal(env.adNamespace.flag, false);
  assert.throws(() => env.adNamespace.detect, ReferenceError);
  assert.throws(() => { env.adNamespace.wall = 3; }, ReferenceError);
  assert.equal(env.adNamespace.wall, 8);
  assert.equal(env.adNamespace.noop(), undefined);
  assert.equal(env.adNamespace.other, 1);
  assert.equal(Object.getOwnPropertyDescriptor(env, "nativeLike").get, getter);
  assert.equal(env.locked, 1);
  env.adNamespace = {flag: true, live: false};
  assert.equal(env.adNamespace.flag, false);
  assert.equal(env.adNamespace.live, true);
  // Same-page route shift to a sensitive flow gives priority to original values.
  env.location.href = "https://fixture.test/checkout";
  env.adNamespace.flag = true;
  env.adNamespace.wall = 5;
  assert.equal(env.adNamespace.flag, true);
  assert.equal(env.adNamespace.wall, 5);
});

test("constant type conflicts and aliased native owners fail open", () => {
  const {env} = fixture();
  env.adFlag = "native site string";
  const d = Object.getOwnPropertyDescriptor(env, "adFlag");
  install([rule("set-constant", "adFlag", "false"), rule("set-constant", "futureAdFlag", "false"), rule("set-constant", "adNamespace.parse", "noopFunc")], env);
  assert.deepEqual(Object.getOwnPropertyDescriptor(env, "adFlag"), d);
  assert.equal(env.futureAdFlag, false);
  env.futureAdFlag = {real: 1};
  assert.deepEqual(env.futureAdFlag, {real: 1});
  assert.equal(Object.getOwnPropertyDescriptor(env, "futureAdFlag").get, undefined);
  const parse = env.JSON.parse;
  env.adNamespace = env.JSON;
  assert.equal(env.JSON.parse, parse);
});

test("inline traps only abort a currently executing matching inline script", () => {
  const {env} = fixture();
  env.adProperty = 9;
  install([rule("abort-current-inline-script", "adProperty", "/adblock/i"), rule("abort-current-inline-script", "adProperty", "adTrap")], env);
  const script = (src, textContent) => ({src, textContent, hasAttribute: k => k === "src" && Boolean(src)});
  env.document.currentScript = script("", "render actual content");
  assert.equal(env.adProperty, 9);
  env.document.currentScript = script("https://fixture.test/app.js", "adblock");
  assert.equal(env.adProperty, 9);
  env.document.currentScript = script("", "runADBLOCKcheck()");
  assert.throws(() => env.adProperty, ReferenceError);
  assert.throws(() => { env.adProperty = 3; }, ReferenceError);
  env.document.currentScript = script("", "adTrap()");
  assert.throws(() => env.adProperty, ReferenceError);
  env.document.currentScript = null;
  env.adProperty = 4;
  assert.equal(env.adProperty, 4);
});

test("JSON prune checks all prerequisite paths and removes named/array/object matches without content reordering", async () => {
  const {env} = fixture();
  const specs = [rule("json-prune", "ads cards.[].adSlot mapping.*.adSlot feed.[-].paid.id sections.{-}.paid", "kind data.items")];
  const sample = {kind: "page", data: {items: [1]}, ads: [1], cards: [{adSlot: 1, keep: 2}, {keep: 3}], mapping: {a: {adSlot: 1, x: 2}}, feed: [{content: 1}, {paid: {id: "x"}}, {content: 2}, {paid: {label: "not matching"}}], sections: {a: {paid: true}, b: {keep: 1}}};
  const wanted = {kind: "page", data: {items: [1]}, cards: [{keep: 2}, {keep: 3}], mapping: {a: {x: 2}}, feed: [{content: 1}, {content: 2}, {paid: {label: "not matching"}}], sections: {b: {keep: 1}}};
  install(specs, env);
  assert.deepEqual(env.JSON.parse(JSON.stringify(sample)), wanted);
  assert.deepEqual(await new env.Response(JSON.stringify(sample)).json(), wanted);
  const missing = {...sample, data: {somethingElse: []}};
  assert.deepEqual(env.JSON.parse(JSON.stringify(missing)), missing);
  assert.deepEqual(env.JSON.parse(JSON.stringify(sample), (_, v) => v), sample);
  assert.throws(() => env.JSON.parse("{not-valid"), SyntaxError);
});

test("JSON traversal is budgeted and does not partially delete an over-budget rule", () => {
  const {env} = fixture();
  install([rule("json-prune", "ads feed.[-].paid")], env);
  const huge = {ads: [1], feed: Array.from({length: 5000}, () => ({paid: 1}))};
  assert.deepEqual(env.JSON.parse(JSON.stringify(huge)), huge);
});

test("matched fetch JSON transforms before consumers see body; unchanged/unmatched/malformed responses stay exact native objects", async () => {
  const {env, response, nativeCalls} = fixture();
  install([rule("json-prune-fetch-response", "ads", "data", "propsToMatch", "url:/api/feed method:GET")], env);
  const changed = response("https://fixture.test/api/feed", '{"ads":[1],"data":[2]}', {"Content-Type": "application/json", "etag": "stale", "content-length": "22", "x-keep": "yes"});
  const out = await env.fetch("/api/feed");
  assert.notEqual(out, changed);
  assert.equal(out.url, changed.url);
  assert.equal(out.type, changed.type);
  assert.equal(out.status, changed.status);
  assert.equal(out.headers.get("etag"), null);
  assert.equal(out.headers.get("content-length"), null);
  assert.equal(out.headers.get("x-keep"), "yes");
  const duplicate = out.clone();
  assert.equal(duplicate.url, out.url);
  assert.deepEqual(await duplicate.json(), {data: [2]});
  assert.equal(await out.text(), '{"data":[2]}');
  const noMatch = response("https://fixture.test/api/feed", ' { "data":[] } ');
  assert.equal(await env.fetch("/api/feed"), noMatch);
  assert.equal(await noMatch.text(), ' { "data":[] } ');
  const invalid = response("https://fixture.test/api/feed", '{malformed');
  assert.equal(await env.fetch("/api/feed"), invalid);
  assert.equal(await invalid.text(), '{malformed');
  const mime = response("https://fixture.test/api/feed", '{"ads":[1],"data":[2]}', {"content-type": "text/html"});
  assert.equal(await env.fetch("/api/feed"), mime);
  const other = response("https://fixture.test/api/other", '{"ads":[1],"data":[2]}');
  assert.equal(await env.fetch("/api/other"), other);
  const redirect = response("https://fixture.test/checkout/api/feed", '{"ads":[1],"data":[2]}');
  assert.equal(await env.fetch("/api/feed"), redirect);
  const oversized = response("https://fixture.test/api/feed", '{"ads":[1],"data":[2]}', {"content-type": "application/json", "content-length": String(5 * 1024 * 1024)});
  assert.equal(await env.fetch("/api/feed"), oversized);
  assert.equal(nativeCalls.length, 7);
});

test("prevent-fetch only answers matched ordinary GET/HEAD; forwards protected, invalid, opaque, aborted and body-bearing flows", async () => {
  const {env, nativeCalls, response} = fixture();
  install([rule("prevent-fetch", "url:ads.example.test", "emptyObj")], env);
  assert.deepEqual(await (await env.fetch("https://ads.example.test/request")).json(), {});
  assert.equal((await env.fetch("https://ads.example.test/request", {method: "HEAD"})).body, null);
  assert.deepEqual(await (await env.fetch(new Request("https://ads.example.test/request"))).json(), {});
  assert.equal(nativeCalls.length, 0);
  const aborted = new AbortController(); aborted.abort();
  for (const [url, init] of [
    ["https://ads.example.test/checkout", undefined],
    ["https://ads.example.test/request", {method: "POST"}],
    ["https://ads.example.test/request", {method: "GET", body: "bad"}],
    ["https://ads.example.test/request", {signal: aborted.signal}],
    ["https://ads.example.test/request", {mode: "no-cors"}],
    ["https://ads.example.test/request", {cache: "invalid"}],
    ["https://auth.ads.example.test/request", undefined],
    ["https://ads.example.test/request?access_token=1", undefined],
    ["https://ads.example.test/api/%63heckout", undefined],
    ["https://good.example.test/request", undefined],
  ]) {
    const native = response(url, "{}");
    assert.equal(await env.fetch(url, init), native);
  }
  assert.equal(nativeCalls.length, 10);
});

test("XHR keeps native request/events/readystate/errors; filters matching completed text and json only", () => {
  const {env} = fixture();
  install([rule("json-prune-xhr-response", "feed.[-].paid", "", "propsToMatch", "url:/api/feed")], env);
  const xhr = new env.XMLHttpRequest(), raw = '{"feed":[{"keep":1},{"paid":2},{"keep":3}]}';
  xhr.open("GET", "/api/feed"); xhr.load(raw, "application/json", 3);
  assert.equal(xhr.responseText, raw);
  xhr.readyState = 4;
  assert.equal(xhr.responseText, '{"feed":[{"keep":1},{"keep":3}]}');
  assert.equal(xhr.response, xhr.responseText);
  xhr.open("GET", "/api/other"); xhr.load(raw);
  assert.equal(xhr.responseText, raw);
  xhr.open("POST", "/api/feed"); xhr.load(raw);
  assert.equal(xhr.responseText, raw);
  xhr.open("GET", "/api/feed"); xhr.responseType = "json"; xhr.load(raw);
  assert.throws(() => xhr.responseText, /InvalidStateError/);
  assert.equal(xhr.response, xhr.json);
  assert.deepEqual(xhr.response, {feed: [{keep: 1}, {keep: 3}]});
  xhr.open("GET", "/api/feed"); xhr.responseType = "arraybuffer"; xhr.load(raw);
  assert.throws(() => xhr.response, /InvalidStateError/); // same fixture-native exception, not an invented response
});

test("explicit media rewrites only exact URL and standard response MIME, with unchanged fallback", async () => {
  const {env, response} = fixture();
  const target = "https://fixture.test/media/main.m3u8";
  let count = 0;
  install([rule("rewrite-hls", target)], env, (text, kind) => { count++; assert.equal(kind, "hls"); return text === "marked" ? "content-only" : text; });
  response(target, "marked", {"content-type": "application/vnd.apple.mpegurl"});
  const out = await env.fetch(target);
  assert.equal(await out.text(), "content-only");
  assert.equal(out.url, target);
  const other = response(target + "?other=1", "marked", {"content-type": "application/vnd.apple.mpegurl"});
  assert.equal(await env.fetch(target + "?other=1"), other);
  const badMime = response(target, "marked", {"content-type": "text/plain"});
  assert.equal(await env.fetch(target), badMime);
  const unchanged = response(target, "unmarked", {"content-type": "application/x-mpegURL"});
  assert.equal(await env.fetch(target), unchanged);
  const xhr = new env.XMLHttpRequest();
  xhr.open("GET", target); xhr.load("marked", "application/vnd.apple.mpegurl");
  assert.equal(xhr.responseText, "content-only");
  assert.equal(xhr.responseText, "content-only");
  assert.equal(count, 3);
});

test("bounded DOM filters affect only selected nodes and never form controls", () => {
  const {env} = fixture();
  const node = (selected, form = false) => {
    const classes = new Set(["ad-wall", "keep"]), attributes = new Set(["data-ad", "data-content"]);
    return {classes, attributes, matches: s => selected && s === ".wall", closest: () => form ? {} : null,
      classList: {contains: k => classes.has(k), remove: k => classes.delete(k)}, hasAttribute: k => attributes.has(k), removeAttribute: k => attributes.delete(k), querySelectorAll: () => []};
  };
  const a = node(true), normal = node(false), form = node(true, true);
  const observers = [], timers = new Set();
  env.document = {readyState: "interactive", querySelectorAll: s => s === ".wall" ? [a, form] : []};
  env.MutationObserver = class { constructor(cb) { this.cb = cb; observers.push(this); } observe() {} disconnect() { this.closed = true; } };
  env.setTimeout = cb => { timers.add(cb); return cb; }; env.clearTimeout = t => timers.delete(t);
  install([rule("remove-class", "ad-wall", ".wall", "stay"), rule("remove-attr", "data-ad", ".wall")], env);
  assert.deepEqual([...a.classes], ["keep"]);
  assert.deepEqual([...a.attributes], ["data-content"]);
  assert.ok(normal.classes.has("ad-wall")); assert.ok(normal.attributes.has("data-ad"));
  assert.ok(form.classes.has("ad-wall")); assert.ok(form.attributes.has("data-ad"));
  const added = node(true);
  observers[0].cb([{type: "childList", addedNodes: [added]}]);
  assert.deepEqual([...added.classes], ["keep"]);
  observers[0].cb(Array.from({length: 201}, () => ({type: "childList", addedNodes: []})));
  assert.equal(observers[0].closed, true);
  assert.equal(timers.size, 0);
});

test("reviewed DOM method acis pairs leave the prototype and unrelated/external/checkout scripts alone", () => {
  const {env} = fixture();
  const proto = {createElement(name) { return {doc: this, name}; }, getElementsByTagName(name) { return [name]; }};
  const descriptors = Object.getOwnPropertyDescriptors(proto);
  const doc = Object.assign(Object.create(proto), {currentScript: null});
  env.document = doc;
  const specs = [
    rule("abort-current-inline-script", "document.createElement", "admiral"),
    rule("abort-current-inline-script", "document.getElementsByTagName", ".pubads"),
    rule("abort-current-inline-script", "admiral"),
    rule("abort-current-inline-script", "document.querySelector", "admiral"),
    rule("abort-current-inline-script", "document.createElement", "/admiral/i"),
    rule("abort-current-inline-script", "adNamespace"),
  ];
  assert.deepEqual(install(specs, env, null, true).map(s => s.ok), [true, true, true, false, false, false]);
  install(specs, env);
  assert.deepEqual(Object.getOwnPropertyDescriptors(proto), descriptors);
  assert.equal(doc.createElement, proto.createElement);
  assert.deepEqual(doc.createElement("header"), {doc, name: "header"});
  assert.deepEqual(doc.getElementsByTagName("main"), ["main"]);
  const script = (src, textContent) => ({src, textContent, hasAttribute: k => k === "src" && Boolean(src)});
  doc.currentScript = script("", "window.admiral && document.createElement('div')");
  assert.throws(() => doc.createElement("div"), ReferenceError);
  assert.throws(() => env.admiral, ReferenceError);
  assert.deepEqual(doc.getElementsByTagName("main"), ["main"]);
  doc.currentScript = script("", "gpt.pubads(); document.getElementsByTagName('div')");
  assert.throws(() => doc.getElementsByTagName("div"), ReferenceError);
  assert.equal(doc.createElement, proto.createElement);
  doc.currentScript = script("https://fixture.test/admiral.js", "admiral");
  assert.equal(doc.createElement, proto.createElement);
  doc.currentScript = script("", "admiral");
  env.location.href = "https://fixture.test/checkout";
  assert.equal(doc.createElement, proto.createElement);
  env.location.href = "https://fixture.test/article";
  doc.currentScript = null;
  const replacement = () => "page override";
  doc.createElement = replacement;
  assert.equal(doc.createElement, replacement);
  assert.equal(Object.getOwnPropertyDescriptor(doc, "createElement").value, replacement);
});

test("a stalled matched clone releases the untouched response at the bounded deadline", async () => {
  const {env, response} = fixture();
  let pending, canceled = false, released = false, timerCleared = false;
  const original = response("https://fixture.test/api/feed", '{"adSlots":[1],"content":7}');
  const reader = {
    read: () => new Promise(resolve => { pending = resolve; }),
    cancel() { canceled = true; pending({done: true}); return Promise.resolve(); },
    releaseLock() { released = true; },
  };
  Object.defineProperty(original, "clone", {value: () => ({body: {getReader: () => reader}})});
  const timer = {};
  env.setTimeout = (fn, ms) => { assert.equal(ms, 2000); queueMicrotask(fn); return timer; };
  env.clearTimeout = t => { assert.equal(t, timer); timerCleared = true; };
  install([rule("json-prune-fetch-response", "adSlots", "", "propsToMatch", "/api/feed")], env);
  const out = await env.fetch("/api/feed");
  assert.equal(out, original);
  assert.deepEqual(await out.json(), {adSlots: [1], content: 7});
  assert.ok(canceled && released && timerCleared);
  assert.equal(install([rule("abort-current-inline-script", "adServer", "/admiral.*$/")], env, null, true)[0].ok, false);
});
