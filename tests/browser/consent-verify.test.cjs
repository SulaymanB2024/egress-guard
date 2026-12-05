"use strict";
// Consent read-back: each tool's stored record decodes to rejected / accepted, and accepted ones get a fix.
const test = require("node:test");
const assert = require("node:assert/strict");
const V = require("../../browser/core/consent-verify.js");

/** A minimal IAB TCF v2 core string with the given purpose-consent bits (1-based purposes). */
function tcfString(purposes = [], specialFeatures = []) {
  const bits = new Array(230).fill(0);
  const put = (start, width, value) => { for (let i = 0; i < width; i++) bits[start + i] = (value >> (width - 1 - i)) & 1; };
  put(0, 6, 2);                                   // version 2
  for (const p of purposes) bits[152 + p - 1] = 1;
  for (const f of specialFeatures) bits[140 + f - 1] = 1;
  const bytes = [];
  for (let i = 0; i < bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8).join("").padEnd(8, "0"), 2));
  return Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const OT = (groups) => `isGpcEnabled=0&datestamp=Mon+Dec+01+2026&version=202409.1.0&interactionCount=1&groups=${encodeURIComponent(groups)}&AwaitingReconsent=false`;

test("OneTrust: necessary-only is rejected; any optional group on is rewritten to necessary-only in place", () => {
  assert.equal(V.verdict({OptanonConsent: OT("C0001:1,C0002:0,C0003:0,C0004:0")}).state, "rejected");
  const v = V.verdict({OptanonConsent: OT("C0001:1,C0002:1,C0003:0,C0004:1")});
  assert.equal(v.state, "accepted");
  assert.equal(v.fixes.length, 1);
  assert.equal(v.fixes[0].op, "set-cookie");
  assert.equal(V.verdict({OptanonConsent: v.fixes[0].value}).state, "rejected", "the rewrite reads back as rejected");
  assert.match(v.fixes[0].value, /^isGpcEnabled=0&datestamp=Mon\+Dec\+01\+2026&.*&AwaitingReconsent=false$/, "everything but groups is untouched");
  assert.equal(V.verdict({OptanonConsent: OT("1:1,2:1")}).fixes[0].value.includes("groups=1%3A1%2C2%3A0"), true, "legacy numeric groups");
});

// IAB's pinned section/model fixtures, independent of any actual user's cookie:
// https://github.com/IABTechLab/iabgpp-es/blob/fd0546e7b28e7e186bc27aac6375e6c10a80e47e/modules/cmpapi/test/GppModel.test.ts
// https://github.com/IABTechLab/iabgpp-es/blob/fd0546e7b28e7e186bc27aac6375e6c10a80e47e/modules/cmpapi/test/encoder/section/UsNat.test.ts
const GPP_NO_OPT_OUT_V1 = "DBABLA~BVQqAAAAAgA.QA";
const GPP_OPTED_OUT_V2 = "DBABLA~CVVVkkkkkpFY.YA";
const GPP_UNSPECIFIED_V2 = "DBABLA~CAAAAAAAAABA.QA";
const OT_NECESSARY_ONLY = OT("C0001:1,C0002:0,C0004:0");

test("OneTrust GPP: an explicit legacy opt-out contradiction prevents a false rejection confirmation", () => {
  const contradicts = [
    GPP_NO_OPT_OUT_V1,
    "DBABLA~BVQqAAAAAg",      // legacy unpadded core, GPC segment omitted
    "DBABLA~BVQqAAAAAgA.YA",  // GPC signal itself does not prove compliance
    "DBABLA~CVVlkkkkkpFY.YA", // sale still active (2, 1, 1)
    "DBABLA~CVVZkkkkkpFY.YA", // sharing still active (1, 2, 1)
    "DBABLA~CVVWkkkkkpFY.YA", // targeted advertising still active (1, 1, 2)
  ];
  for (const value of contradicts) {
    const result = V.verdict({OptanonConsent: OT_NECESSARY_ONLY, OTGPPConsent: value});
    assert.equal(result.state, "unknown", value);
    assert.deepEqual(result.tools, [
      {tool: "OneTrust", state: "rejected", record: "OptanonConsent", where: "cookie"},
      {tool: "OneTrust GPP", state: "unknown", record: "OTGPPConsent", where: "cookie"},
    ]);
    assert.deepEqual(result.fixes, []);
    assert.equal(V.verdict({OTGPPConsent: value}).state, "unknown", value);
  }
});

test("OneTrust GPP: compatible or unspecified choices do not establish rejection by themselves", () => {
  for (const value of [GPP_OPTED_OUT_V2, GPP_UNSPECIFIED_V2, "DBABLA~BAAAVVVVUQA.QA"]) {
    assert.deepEqual(V.verdict({OTGPPConsent: value}), {state: "unknown", tools: [], fixes: []});
    assert.equal(V.verdict({OptanonConsent: OT_NECESSARY_ONLY, OTGPPConsent: value}).state, "rejected");
  }
  const accepted = OT("C0001:1,C0002:1,C0004:0");
  const before = V.verdict({OptanonConsent: accepted});
  const after = V.verdict({OptanonConsent: accepted, OTGPPConsent: GPP_NO_OPT_OUT_V1});
  assert.equal(after.state, "accepted");
  assert.deepEqual(after.fixes, before.fixes, "only the existing OneTrust group record gets a fix");
});

test("OneTrust GPP: the verifier ignores unsupported sections, versions and malformed fields", () => {
  const unsupported = [
    "DBABMA~BVQqAAAAAgA.QA",         // another header
    "DBABLA~BVQqAAAAAgA.QA~AAAA",    // another section
    "DBABLA~DVQqAAAAAgA.QA",         // version 3 has a different layout
    "DBABLA~CVQqAAAAAgA.QA",         // v2 version with a v1 layout
    "DBABLA~BVQqAAAAAgA!.QA",        // invalid alphabet
    "DBABLA~BVQqAAAAAgB.QA",         // nonzero padding
    "DBABLA~B_QqAAAAAgA.QA",         // reserved core values
    "DBABLA~BVQqAAAAAAAA.QA",        // absent MSPA covered-transaction choice
    "DBABLA~BVQqAAAAAgA.QB",         // invalid GPC padding
    "DBABLA~BVQqAAAAAgA.AA",         // wrong GPC segment type
    "DBABLA~BVQqAAAAAgA.QA.YA",      // duplicate GPC segment
    GPP_NO_OPT_OUT_V1 + "\n",
  ];
  const expected = V.verdict({OptanonConsent: OT_NECESSARY_ONLY});
  for (const value of unsupported) {
    assert.deepEqual(V.verdict({OptanonConsent: OT_NECESSARY_ONLY, OTGPPConsent: value}), expected, value);
    assert.deepEqual(V.verdict({OTGPPConsent: value}), {state: "unknown", tools: [], fixes: []}, value);
  }
  assert.deepEqual(V.verdict({OptanonConsent: OT_NECESSARY_ONLY, OtherGPPConsent: GPP_NO_OPT_OUT_V1}), expected);
});

test("Cookiebot, CookieYes, Didomi, TrustArc, Complianz and Iubenda records", () => {
  const cb = (m) => encodeURIComponent(`{stamp:'x',necessary:true,preferences:false,statistics:false,marketing:${m},method:'explicit',ver:1}`);
  assert.equal(V.verdict({CookieConsent: cb(false)}).state, "rejected");
  assert.deepEqual(V.verdict({CookieConsent: cb(true)}).fixes, [{op: "remove-cookie", name: "CookieConsent"}]);
  assert.equal(V.verdict({CookieConsent: "-2"}).state, "unknown");
  assert.equal(V.verdict({"cookieyes-consent": "consentid:a,consent:no,action:yes,necessary:yes,functional:no,analytics:no,performance:no,advertisement:no"}).state, "rejected");
  assert.equal(V.verdict({"cookieyes-consent": "consentid:a,consent:yes,action:yes,necessary:yes,functional:yes,analytics:yes,performance:yes,advertisement:yes"}).state, "accepted");
  const didomi = (o) => Buffer.from(JSON.stringify(o)).toString("base64");
  assert.equal(V.verdict({didomi_token: didomi({purposes: {enabled: [], disabled: ["analytics"]}, vendors: {enabled: [], disabled: [1]}})}).state, "rejected");
  assert.equal(V.verdict({didomi_token: didomi({purposes: {enabled: ["analytics"]}})}).state, "accepted");
  assert.equal(V.verdict({notice_preferences: "0:"}).state, "rejected");
  assert.equal(V.verdict({notice_preferences: "2:"}).state, "accepted");
  assert.equal(V.verdict({cmplz_marketing: "deny", cmplz_statistics: "deny"}).state, "rejected");
  assert.equal(V.verdict({cmplz_marketing: "allow"}).state, "accepted");
  assert.equal(V.verdict({"_iub_cs-123": JSON.stringify({purposes: {1: true, 2: false, 3: false}})}).state, "rejected");
  assert.equal(V.verdict({"_iub_cs-123": JSON.stringify({purposes: {1: true, 4: true}})}).state, "accepted");
});

test("IAB TCF v2 purpose and special-feature bits, in a cookie or in localStorage", () => {
  assert.equal(V.verdict({"euconsent-v2": tcfString([])}).state, "rejected");
  assert.equal(V.verdict({"euconsent-v2": tcfString([1, 3, 7])}).state, "accepted");
  assert.equal(V.verdict({"euconsent-v2": tcfString([], [1])}).state, "accepted", "precise geolocation opt-in counts");
  assert.deepEqual(V.verdict({}, {"euconsent-v2": tcfString([2])}).fixes, [{op: "remove-storage", key: "euconsent-v2"}]);
  assert.equal(V.verdict({"euconsent-v2": "short"}).state, "unknown");
});

test("US Privacy opt-out is rewritten to opted out", () => {
  assert.equal(V.verdict({usprivacy: "1YYN"}).state, "rejected");
  assert.deepEqual(V.verdict({usprivacy: "1YNN"}).fixes, [{op: "set-cookie", name: "usprivacy", value: "1YYN"}]);
  assert.equal(V.verdict({usprivacy: "1---"}).state, "unknown");
});

test("any accepted record wins; unrelated cookies are ignored", () => {
  const v = V.verdict({usprivacy: "1YYN", OptanonConsent: OT("C0001:1,C0004:1"), session: "abc", _ga: "GA1.2.3.4"});
  assert.equal(v.state, "accepted");
  assert.deepEqual(v.tools.map((t) => [t.tool, t.state]).sort(), [["OneTrust", "accepted"], ["US Privacy", "rejected"]]);
  assert.equal(V.verdict({session: "abc"}).state, "unknown");
});
