"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const compiler = require("../../scripts/lib/cosmetic-compiler.cjs"), C = require("../../browser/core/cosmetic.js");
const H = require("./support/content-harness.cjs");
const build = (...lines) => compiler.compileCosmetics([lines.join("\n")]);
const page = options => H.content({generic: true, semantic: false, ...options});
const mutate = (p, target, type = "characterData", more = {}) => { p.t.emit([{type, target, ...more}]); p.t.flush(); };

test("compiled extended rules are site-scoped, serialized and subject to both forms of exception", () => {
  const rule = ".card:has-text(Sponsored)";
  const d = build(
    `publisher.example#?#${rule}`,
    `sub.publisher.example#@?#${rule}`,
    `##${rule}`,
    "#?#.unscoped:has-text(Advertisement)",
    "@@||publisher.example/private^$specifichide",
    "publisher.example##.card:has-text(/(a+)+$/)",
    "publisher.example##+js(set, foo, bar)");
  assert.equal(d.stats.procedural, 1);
  assert.equal(d.stats.dropped["unscoped-procedural"], 2);
  assert.equal(d.rules.length, 1);
  assert.ok(d.rules[0].program);
  assert.equal(C.scopedRules("publisher.example", d).length, 1);
  assert.deepEqual(C.scopedRules("another.example", d), []);
  assert.deepEqual(C.scopedRules("sub.publisher.example", d), []);
  assert.deepEqual(C.scopedRules("publisher.example", d, 200, "https://publisher.example/private/settings"), []);
  const split = compiler.splitForPage(d);
  assert.equal(split.page.rules.length, 0);
  const sent = C.hostScopedRules("publisher.example", JSON.parse(JSON.stringify(split.worker)));
  assert.equal(sent[0].program.version, 1);
  const literal = build("publisher.example#?#.card:has-text([data-id=x])");
  assert.equal(literal.rules[0].program.steps[0].matcher.value, "[data-id=x]", "CSS canonicalization never rewrites text operands");
});

test("a procedural disclosure hides its upward card, not primary/commerce content, and releases when the label changes", async () => {
  const d = build("publisher.example#?#.badge:has-text(Sponsored):upward(.card):remove()");
  const scoped = C.hostScopedRules("publisher.example", compiler.splitForPage(d).worker);
  const p = await page({data: compiler.splitForPage(d).page, scoped,
    markup: '<div class="card" id="paid"><span id="badge" class="badge">Sponsored</span>Placement</div><div class="card" id="organic"><span class="badge">Recipe</span>Content</div><main id="primary"><h1>Article</h1></main><div class="card" id="cart"><span class="badge">Sponsored</span><form><button>Checkout</button></form></div>'});
  p.t.flush();
  assert.equal(p.hidden("paid"), true);
  for (const id of ["organic", "primary", "cart"]) assert.equal(p.hidden(id), false, id);
  assert.ok(p.doc.getElementById("paid").isConnected, ":remove() is a reversible hide, never DOM removal");
  const badge = p.doc.getElementById("badge"); badge.textContent = "Organic";
  mutate(p, badge); assert.equal(p.hidden("paid"), false);
  badge.textContent = "Sponsored"; mutate(p, badge); assert.equal(p.hidden("paid"), true);
  p.api.setGeneric(false); p.t.flush(); assert.equal(p.hidden("paid"), false);
});

test("procedural text rules honor SPA page exceptions and never apply to an unrelated host", async () => {
  const d = build("publisher.example#?#.card:has-text(Sponsored)", "@@||publisher.example/private^$elemhide");
  const p = await page({data: d, markup: '<div class="card" id="paid">Sponsored</div>'});
  p.t.flush(); assert.equal(p.hidden("paid"), true);
  p.ctx.location.href = "https://publisher.example/private/settings";
  await p.send({type: "page-location"}); p.t.flush(); assert.equal(p.hidden("paid"), false);
  const other = await page({host: "another.example", data: d, markup: '<div class="card" id="paid">Sponsored</div>'});
  other.t.flush(); assert.equal(other.hidden("paid"), false);
});
