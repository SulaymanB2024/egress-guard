"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const S = require("../../browser/core/cosmetic-selectors.js");
const manual = require("../../browser/core/selectors.js");
const {parseHTML} = require("./support/dom-stub.cjs");
const page = markup => parseHTML(`<html><head></head><body>${markup}</body></html>`);
function program(selector) {
  const result = S.compileSelector(selector);
  assert.equal(result.ok, true, `${selector}: ${result.error || ""}`);
  assert.equal(result.relational, true);
  assert.ok(result.program);
  assert.equal(S.validateSelector(selector).ok, false, "procedural selectors aren't native CSS");
  assert.equal(manual.validateSelector(selector).ok, false, "manual rules don't gain procedural authority");
  const serialized = JSON.parse(JSON.stringify(result.program));
  assert.equal(S.validProgram(serialized), true, "build output remains admissible after JSON transfer");
  return serialized;
}
const ids = (doc, p, limit) => {
  const result = S.queryProgram(doc, p, limit);
  assert.equal(result.overflow, false);
  return result.matches.map(({node, seed}) => [node.id, seed.id]);
};

test("native imports retain bounded relations, read-only frames and safe CSS lexical extensions", () => {
  for (const selector of [
    '.ad-shell:has(> iframe[src*="ads.test"])',
    '.ad-shell:has(> span):has(+ .notice)',
    String.raw`.md\:block.h-\[250px\][data-label='Paid (ad)']`,
    String.raw`#\30 _ad`,
    String.raw`.card[data-label="Ad \"placement\""]`,
    `.card:not([data-label='Foo)'])`,
  ]) {
    const result = S.compileSelector(selector);
    assert.equal(result.ok, true, `${selector}: ${result.error || ""}`);
    assert.equal(result.program, undefined);
    assert.equal(manual.validateSelector(selector).ok, false, selector);
  }
  for (const selector of [
    "div:has(.ad)", "iframe.ad", "form.ad", "nav.ad", ".ad:has(script[src])", ".ad:has(.a .b .c .d)",
    ".ad:has(.a,.b,.c)", ".ad:has(.a):has(.b):has(.c)", ".ad:has(.a)body", ".ad:not(:has(.a))",
    String.raw`.x\;body`, String.raw`.x\7b body`, `.ad[style='display:none']`, `.ad[onclick='foo']`,
    `.ad[data-x='javascript:alert(1)']`, `.ad[data-x='unterminated]`, ".ad{display:none}",
  ]) assert.equal(S.compileSelector(selector).ok, false, selector);
});

test("compiled text predicates mean literal, case-sensitive text, not CSS or executable code", () => {
  const p = program('.entry:has-text("Paid placement")');
  const doc = page('<div id="ad" class="entry">Paid <span>placement</span></div><div id="organic" class="entry">Paid report</div><div id="case" class="entry">paid placement</div>');
  assert.deepEqual(ids(doc, p), [["ad", "ad"]]);
  const ad = doc.getElementById("ad");
  Object.defineProperty(ad, "textContent", {get() { throw Error("unbounded textContent read"); }});
  assert.equal(S.matchProgram(ad, p), ad);
  assert.deepEqual(ids(ad, p), [["ad", "ad"]], "subtree scan includes its matching root");
  ad.children[0].textContent = "editorial";
  assert.equal(S.matchProgram(ad, p), null);
  assert.deepEqual(ids(doc, p), []);
  const literal = program('.entry:contains(Ad (paid))');
  const organic = doc.getElementById("organic");
  organic.textContent = "Ad (paid)";
  assert.equal(S.matchProgram(organic, literal), organic);
});

test("nested procedural :has keeps direct, descendant, sibling and alternate relative scopes", () => {
  const doc = page(`
    <article id="ad" class="card"><div class="label"><span>Sponsored</span></div></article><div class="note">Paid</div>
    <article id="wrong-depth" class="card"><section><div class="label"><span>Sponsored</span></div></section></article><div class="note">Paid</div>
    <article id="wrong-sibling" class="card"><div class="label"><span>Sponsored</span></div></article><div class="note">Organic</div>
    <article id="organic" class="card"><div class="label"><span>Editorial</span></div></article><div class="note">Paid</div>`);
  const p = program('.card:has(> .label:has(span:has-text(Sponsored))):has(+ .note:has-text(Paid))');
  assert.deepEqual(ids(doc, p), [["ad", "ad"]]);
  assert.deepEqual(ids(doc, program('.card:has(.label span:has-text(Sponsored))')), [["ad", "ad"], ["wrong-depth", "wrong-depth"], ["wrong-sibling", "wrong-sibling"]]);
  assert.deepEqual(ids(doc, program('.card:has(> aside, > .label:has-text(Organic))')), []);
  const ad = doc.getElementById("ad");
  ad.children[0].children[0].textContent = "Editorial";
  assert.equal(S.matchProgram(ad, p), null);
  assert.deepEqual(ids(doc, p), []);
});

test("bounded compiled regex agrees with its accepted safe syntax, including multilingual and zero-width label tails", () => {
  const doc = page('<div id="seed" class="label"></div>'), seed = doc.getElementById("seed");
  const cases = [
    [/^(?:AD|An[uú]ncio|광고|広告)$/i, ["Ad", "AD", "anúncio", "Anuncio", "광고", "広告", "Not Ad", "Ad ", ""]],
    [/^ads?$/i, ["ad", "Ads", "ADSx", "ads\n", ""]],
    [/foo.{0,2}bar/, ["foobar", "fooXbar", "fooXYbar", "fooXYZbar", "foo\nbar", "prefixfoobar suffix"]],
    [/^label \d{1,3}$/, ["label 0", "label 123", "label 1234", "label ", "label １２"]],
    [/\[Paid\]/, ["[Paid]", "Paid", "prefix[Paid]suffix"]],
    [/^Sponsored$/i, ["sponsored", "SPONSORED", "ſponsored", "Sponsored ", "Sponsored\n"]],
    [/(Ad|Sponsorisé)[\u200B-\u200D\uFEFF]*$/, ["Ad", "Ad\u200b\ufeff", "prefixSponsorisé\u200c", "Ad\u200e", "Ad x", "Paid"]],
    [/^Ad\u200b[\u200b]*$/, ["Ad", "Ad\u200b", "Ad\u200b\u200b", "prefixAd\u200b", "Ad\u200c"]],
  ];
  for (const [regex, values] of cases) {
    const p = program(`.label:has-text(/${regex.source}/${regex.flags})`);
    for (const value of values) {
      seed.textContent = value;
      assert.equal(Boolean(S.matchProgram(seed, p)), regex.test(value), `${regex} on ${JSON.stringify(value)}`);
    }
  }
});

test("ancestor projection is bounded, protected, deduplicated and remove is visual only", () => {
  const doc = page('<article id="card" class="card"><span id="first" class="label">Sponsored</span><span id="second" class="label">Sponsored</span></article><main id="main"><span id="protected" class="label">Sponsored</span></main><span id="body-child" class="label">Sponsored</span>');
  const p = program('.label:has-text(Sponsored):upward(1):remove()');
  assert.deepEqual(ids(doc, p), [["card", "first"]]);
  const card = doc.getElementById("card"), first = doc.getElementById("first");
  assert.equal(S.matchProgram(first, program('.label:if(span):upward(.card)')), null);
  assert.equal(S.matchProgram(first, program('.label:has-text(Sponsored):upward(.card)')), card);
  assert.equal(S.matchProgram(card, p), null, "revalidation uses the original seed");
  assert.equal(card.isConnected, true, ":remove() never deletes or hides elements itself");
  assert.equal(card.style.getPropertyValue("display"), "");
  first.remove();
  assert.equal(S.matchProgram(first, p), null);
  assert.deepEqual(ids(doc, p), [["card", "second"]]);
});

test("computed-style predicates are exact or compiled regex and exclude layout/self-hide properties", () => {
  const doc = page('<div id="ad" class="card" style="position:fixed;z-index:1000">Ad</div><div id="organic" class="card" style="position:absolute;z-index:1000">Organic</div>');
  let reads = 0;
  doc.defaultView = {getComputedStyle(node) { reads++; return node.style; }};
  const p = program(String.raw`.card:matches-css(position: fixed):matches-css(z-index: /^10\d{2}$/):min-text-length(2)`);
  assert.deepEqual(ids(doc, p), [["ad", "ad"]]);
  assert.equal(reads, 3);
  assert.deepEqual(ids(doc, program('.card:matches-css(position: fix)')), []);
  const ad = doc.getElementById("ad"); ad.style.setProperty("position", "absolute");
  assert.equal(S.matchProgram(ad, p), null);
  for (const property of ["display", "width", "height", "background-image", "--custom"]) assert.equal(S.compileSelector(`.card:matches-css(${property}: none)`).ok, false, property);
});

test("unsafe, ambiguous, overbroad and executable procedural syntax is refused", () => {
  for (const selector of [
    "body:has-text(Ad)", "main.content:has-text(Ad)", "form.ad:has-text(Ad)", "div:has-text(Ad)", "* :has-text(Ad)",
    ".card :has-text(Ad)", ".card:has-text(Ad) .other", ".a:has-text(Ad),.b", ".card:has-text()", ".card:has-text(   )",
    ".card:has-text(/.*/)", ".card:has-text(/(a+)+$/)", ".card:has-text(/foo[ab]*$/)", ".card:has-text(/(a|aa)+$/)",
    String.raw`.card:has-text(/(Ad)\1/)`, ".card:has-text(/Ad(?=Sponsor)/)", ".card:has-text(/Ad{1,100}/)", ".card:has-text(/Ad|/)", ".card:has-text(/Ad/g)",
    ".card:has(.a:has(.b:has(.c:has-text(Ad))))", ".card:has(.a .b .c .d:has-text(Ad))", ".card:has(script:has-text(Ad))", ".card:has(>:has-text(Ad))",
    ".card:upward(0)", ".card:upward(6)", ".card:upward(body)", ".card:upward(main.page)", ".card:upward(.a .b)", ".card:upward(1):upward(1)",
    ".card:has(.a:upward(1))", ".card:has(.a:remove())", ".card:remove(foo)", ".card:remove():has-text(Ad)",
    "+js(foo)", ".card:xpath(//body)", ".card:style(display:none)", ".card:if-not(.organic)", ".card:matches-css(url: foo)",
  ]) assert.equal(S.compileSelector(selector).ok, false, selector);
});

test("candidate, match, text, traversal and computed-style budgets fail closed without partial hides", () => {
  const p = program('.card:has-text(Sponsored)');
  const many = n => page('<div class="card">Sponsored</div>'.repeat(n));
  assert.deepEqual(S.queryProgram(many(S.MAX_CANDIDATES + 1), p), {matches: [], overflow: true});
  assert.deepEqual(S.queryProgram(many(26), p), {matches: [], overflow: true});
  assert.deepEqual(S.queryProgram(many(2), p, 1), {matches: [], overflow: true});
  const doc = page(`<div id="small" class="card">Sponsored</div><div id="large" class="card">Sponsored${"x".repeat(S.MAX_TEXT)}</div>`);
  assert.deepEqual(S.queryProgram(doc, p), {matches: [], overflow: true}, "an exceeded text bound doesn't produce partial output");
  assert.equal(S.matchProgram(doc.getElementById("large"), p), null);
  const tree = page('<div class="card">' + '<i></i>'.repeat(S.MAX_DOM_VISITS + 1) + '</div>');
  assert.deepEqual(S.queryProgram(tree, program('.card:has(.label:has-text(Ad))')), {matches: [], overflow: true});
  const deep = page('<div class="card">' + '<div>'.repeat(40) + '<span class="label">Ad</span>' + '</div>'.repeat(41));
  assert.deepEqual(S.queryProgram(deep, program('.card:has(.label:has-text(Ad))')), {matches: [], overflow: true});
  const fragmented = page('<div class="card">' + '<span>x</span>'.repeat(150) + 'Sponsored</div>');
  assert.deepEqual(S.queryProgram(fragmented, p), {matches: [], overflow: true});
  const styles = many(20); let reads = 0;
  styles.defaultView = {getComputedStyle() { reads++; return {getPropertyValue: () => "absolute"}; }};
  assert.deepEqual(S.queryProgram(styles, program('.card:matches-css(position: fixed)')), {matches: [], overflow: true});
  assert.equal(reads, 16);
});

test("received program data is shape-checked, immutable and unable to forge broad or executable steps", () => {
  const compiled = S.compileSelector('.card:has-text(Sponsored)').program;
  const clone = () => JSON.parse(JSON.stringify(compiled));
  const frozen = Object.freeze(clone()); assert.equal(S.validProgram(frozen), true);
  assert.ok(Object.isFrozen(frozen.steps[0].matcher));
  assert.throws(() => { frozen.steps[0].matcher.value = ""; }, TypeError);
  const broad = clone(); broad.seed = "body";
  const executable = clone(); executable.steps[0] = {op: "eval", source: "no"};
  const empty = clone(); empty.steps[0].matcher.value = "";
  const sparse = clone(); delete sparse.steps[0];
  for (const forged of [broad, executable, empty, sparse]) {
    assert.equal(S.validProgram(forged), false);
    assert.deepEqual(S.queryProgram(page('<div class="card">Sponsored</div>'), forged), {matches: [], overflow: true});
  }
});
