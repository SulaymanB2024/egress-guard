const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), vm = require("node:vm");
const c = require("../../scripts/lib/scriptlet-compiler.cjs");
const runtime = fs.readFileSync(require.resolve("../../browser/page-scriptlets.js"), "utf8");
const install = vm.runInNewContext(runtime, {URL});
const validate = spec => install([spec], undefined, null, true)[0];
const compile = (text, sites = ["example.test", "other.test"], limits = c.LIMITS) =>
  c.compileScriptlets([{id: "fixture", text}], {validate, sites, limits});
const selected = (r, hostname, pathname = "/story") => {
  const site = r.entries.find(s => hostname === s.site || hostname.endsWith("." + s.site));
  if (!site) return [];
  const script = c.renderSite(site, {runtime: "(function(specs){globalThis.output = specs;})"});
  const context = {location: {hostname, pathname}};
  vm.runInNewContext(script.source, context);
  return JSON.parse(JSON.stringify(context.output || []));
};

test("argument grammar preserves regex and CSS text, supports quoted commas and rejects malformed quote", () => {
  assert.deepEqual(c.splitArgs(String.raw` set, 'ad,slot', /ad\,marker/i `), ["set", "ad,slot", "/ad,marker/i"]);
  assert.deepEqual(c.splitArgs("json-prune-fetch-response, adSlots, , propsToMatch, url:/config"), ["json-prune-fetch-response", "adSlots", "", "propsToMatch", "url:/config"]);
  assert.equal(c.splitArgs("set, 'unclosed, true"), null);
  assert.equal(c.splitArgs("set, 'a' followed, true"), null);
});
test("specific scopes, negative scopes and exceptions never widen the scriptlet", () => {
  const r = compile(`example.test,~mail.example.test##+js(set, adSlots, undefined)
sub.example.test#@#+js(set-constant, adSlots, undefined)
except.example.test#@#+js()
other.test##+js(set, adSlots, undefined)
other.test##+js(set-constant, adSlots, undefined)
##+js(set, adSlots, false)
example.test#@#+js(unsupported-resource)
example.test##+js(set, Object.prototype.adSlots, true)
example.test##+js(trusted-set, adSlots, "arbitrary")
!#if env_firefox
example.test##+js(set, adServer, false)
!#endif`);
  const spec = {name:"set-constant",args:["adSlots","undefined"]};
  assert.deepEqual(selected(r, "www.example.test"), [spec]);
  assert.deepEqual(selected(r, "sub.example.test"), []);
  assert.deepEqual(selected(r, "except.example.test"), []);
  assert.deepEqual(selected(r, "mail.example.test"), []);
  assert.deepEqual(selected(r, "www.example.test", "/account/login"), []);
  assert.deepEqual(selected(r, "www.other.test"), [spec]);
  assert.deepEqual(selected(r, "unrelated.test"), []);
  assert.equal(r.stats.duplicateRows, 1);
  assert.equal(r.stats.controlRows, 3);
  assert.equal(r.stats.rows, r.stats.enabledRows + r.stats.duplicateRows + r.stats.controlRows + r.stats.droppedRows);
});
test("entity exceptions only restrict matching known entities; malformed active exception fails closed", () => {
  const result = compile(`example.test,other.test##+js(set, adSlots, null)
example.*#@#+js(set, adSlots, null)
somewhere.*#@#+js(unimplemented-resource)`);
  assert.deepEqual(selected(result,"example.test"), []);
  assert.equal(selected(result,"other.test").length, 1);
  assert.equal(compile("example.test##+js(set, adSlots, null)\n#@#+js(").stats.specs, 0);
});
test("a wildcard negation, broad array erasure or sensitive operation is never broadened", () => {
  const r = compile(`example.test,~some>>##+js(set, adSlots, false)
example.test##+js(json-prune, *)
example.test##+js(json-prune-fetch-response, tiles.[-].isAd, , propsToMatch, /config)
example.test##+js(set, paymentToken, null)
example.test##+js(prevent-fetch, /checkout)
example.test##+js(set, adSlots, null)`);
  assert.equal(r.stats.specs, 1);
  assert.equal(r.stats.droppedRows, 5);
});
test("budgets are deterministic and prefer target sites over later nonpriority rows", () => {
  const r = compile(`other.test##+js(set, adServer, null)
example.test##+js(set, adSlots, null)
example.test##+js(set, adConfig, null)`, ["example.test","other.test"],
  {...c.LIMITS, sites:1, perSite:1, total:1});
  assert.equal(r.stats.specs,1);
  assert.equal(r.entries[0].site,"example.test");
  assert.equal(r.stats.dropped["scriptlet site/spec/regex budget"],2);
  const file = c.renderSite(r.entries[0], {runtime});
  assert.ok(file.file.match(/^scriptlets\/eg-sl-[a-f0-9]{20}-[a-f0-9]{16}\.js$/));
  assert.deepEqual(file.matches, ["*://*.example.test/*"]);
  assert.equal(file.allFrames,false);
  assert.equal(file.source.includes("globalThis.EG"),false);
});

test("marked-media rewrite requires explicit code-owned exact qualified presentation", () => {
  const r = compile("example.test##+js(set, adSlots, null)");
  const target = {host:"other.test",url:"https://media.other.test/vod/main.m3u8",kind:"hls",evidence:"synthetic VOD"};
  c.addMediaTargets(r,[target],{sites:["example.test","other.test"],validate});
  assert.equal(r.stats.mediaSpecs,1);
  assert.deepEqual(selected(r,"other.test"),[{name:"rewrite-hls",args:[target.url]}]);
  assert.deepEqual(selected(r,"sub.other.test"),[]);
  assert.throws(()=>c.addMediaTargets(r,[{...target,url:target.url+"?token=synthetic"}],{sites:["other.test"],validate}),/Unqualified/);
  assert.throws(()=>c.addMediaTargets(r,[{...target,evidence:""}],{sites:["other.test"],validate}),/evidence/);
});
