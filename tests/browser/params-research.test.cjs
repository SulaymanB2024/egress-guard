"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const params = require("../../browser/core/params.js");
const {compileRemoveParams} = require("../../scripts/lib/removeparam-compiler.cjs");

test("documented oppref attribution is removed while functional keys and guarded URLs survive", () => {
  const compiled = compileRemoveParams("$removeparam=fixture_click\n@@||exempt.example^$removeparam=oppref\n");
  const product = "https://research-landing.test/product?product=7&oppref=fixture-click&oppref_extra=keep&OPPREF=keep";
  const expected = "https://research-landing.test/product?product=7&oppref_extra=keep&OPPREF=keep";
  for (const data of [undefined, compiled.data]) {
    assert.deepEqual(params.clean(product, {data}), {url: expected, removed: ["oppref"]});
    assert.deepEqual(params.clean("https://research-landing.test/product?%6fppref=fixture&product=7", {data}), {
      url: "https://research-landing.test/product?product=7", removed: ["oppref"],
    });
    for (const url of [
      "https://research-landing.test/login?state=fixture-state&oppref=fixture-click",
      "https://research-landing.test/unsubscribe?token=fixture-token&oppref=fixture-click",
      "https://research-landing.test/product?signature=fixture-signature&oppref=fixture-click",
      "https://accounts.google.com/?oppref=fixture-click",
      "https://research-landing.test/product?oppref_extra=keep&OPPREF=keep",
    ]) assert.deepEqual(params.clean(url, {data}), {url, removed: []});
  }
  const exempt = "https://exempt.example/product?oppref=fixture-click";
  assert.deepEqual(params.clean(exempt, {data: compiled.data}), {url: exempt, removed: []});

  const nativeRules = compiled.rules.filter(rule => rule.action.redirect?.transform?.queryTransform?.removeParams.includes("oppref"));
  assert.ok(nativeRules.length > 0, "the generated navigation rules include the exact name");
  assert.ok(nativeRules.some(rule => new RegExp(rule.condition.regexFilter).test(product)));
  assert.ok(nativeRules.every(rule => rule.condition.isUrlFilterCaseSensitive === true));
  const lookalike = "https://research-landing.test/product?oppref_extra=keep&OPPREF=keep";
  assert.ok(nativeRules.every(rule => !new RegExp(rule.condition.regexFilter).test(lookalike)));
});

test("clean no-op URLs skip policy preparation but query and path removals still validate it", () => {
  let reads = 0;
  const data = {
    schema: 1, generated: true, disabled: false,
    get groups() {
      reads++;
      return [{names: ["oppref"], include: [], exclude: [], excludeLabels: []}];
    },
  };
  for (const url of [
    "https://site-a.test/article",
    "https://site-a.test/article?",
    "https://site-a.test/article#section",
    "https://site-a.test/dp/item/ref=ordinary-path",
    "https://www.amazon.com/dp/item",
  ]) assert.deepEqual(params.clean(url, {data}), {url, removed: []});
  assert.equal(reads, 0, "the generated groups must remain unprepared for no-op URLs");

  assert.deepEqual(params.clean("https://site-a.test/article?oppref=fixture", {data}), {
    url: "https://site-a.test/article", removed: ["oppref"],
  });
  assert.ok(reads > 0, "a possible query removal still prepares the policy");

  reads = 0;
  const pathData = {schema: 1, generated: true, disabled: false, get groups() { reads++; return []; }};
  assert.deepEqual(params.clean("https://www.amazon.com/dp/item/ref=fixture", {data: pathData}), {
    url: "https://www.amazon.com/dp/item", removed: ["/ref="],
  });
  assert.ok(reads > 0, "a possible path removal still prepares the policy");

  const malformed = {schema: 1, generated: true, disabled: false, groups: null};
  for (const url of ["https://site-a.test/article", "https://site-a.test/article?oppref=fixture", "https://www.amazon.com/dp/item/ref=fixture"]) {
    assert.deepEqual(params.clean(url, {data: malformed}), {url, removed: []}, "malformed policy stays fail-closed");
  }
});
