"use strict";
// URL filters (EasyPrivacy/EasyList conversion), link unwrapping, privacy rules, site modes and surrogates.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const dnr = require("../../browser/core/dnr.js");
const links = require("../../browser/core/links.js");
const hosts = require("../../browser/core/hosts.js");
const abp = require("../../scripts/lib/abp-dnr.cjs");

const root = path.resolve(__dirname, "../..");
const UNWRAP = "chrome-extension://danbhmcinakkkkbobacafgidgkfibfmg/unwrap.html";

// ---- a model of Chrome's documented matching, enough for the rule shapes the build emits ----
function urlFilterRegex(filter) {
  let re = "";
  let i = 0;
  if (filter.startsWith("||")) { re = "^[a-z][a-z0-9+.-]*://([^/?#]*\\.)?"; i = 2; } else if (filter.startsWith("|")) { re = "^"; i = 1; }
  for (; i < filter.length; i++) {
    const c = filter[i];
    if (c === "*") re += ".*";
    else if (c === "^") re += "(?:[^A-Za-z0-9_.%-]|$)";
    else if (c === "|" && i === filter.length - 1) re += "$";
    else re += c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  return re;
}
const covers = (list, name) => list.some((d) => name === d || name.endsWith(`.${d}`));
function matches(rule, req) {
  const c = rule.condition;
  const url = new URL(req.url);
  const host = url.hostname;
  const types = c.resourceTypes || dnr.SUBRESOURCE_TYPES.filter((t) => !(c.excludedResourceTypes || []).includes(t));
  if (!types.includes(req.type)) return false;
  if (c.requestMethods && !c.requestMethods.includes(req.method || "get")) return false;
  if (c.excludedRequestMethods && c.excludedRequestMethods.includes(req.method || "get")) return false;
  if (c.requestDomains && !covers(c.requestDomains, host)) return false;
  if (c.excludedRequestDomains && covers(c.excludedRequestDomains, host)) return false;
  const top = req.top || req.initiator;
  if (c.topDomains && !(top && covers(c.topDomains, top))) return false;
  if (c.excludedTopDomains && top && covers(c.excludedTopDomains, top)) return false;
  if (c.initiatorDomains && !(req.initiator && covers(c.initiatorDomains, req.initiator))) return false;
  if (c.excludedInitiatorDomains && req.initiator && covers(c.excludedInitiatorDomains, req.initiator)) return false;
  if (c.tabIds && !c.tabIds.includes(req.tabId)) return false;
  if (c.domainType) {
    const third = !req.initiator || hosts.siteOf(req.initiator) !== hosts.siteOf(host);
    if ((c.domainType === "thirdParty") !== third) return false;
  }
  // Response-header conditions: a block needs the matching answer; the header-rewriting rules are checked without one.
  if (c.responseHeaders && (req.responseHeaders || rule.action.type === "block") && !c.responseHeaders.some((h) => {
    const value = (req.responseHeaders || {})[h.header];
    return value !== undefined && (!h.values || h.values.some((glob) => new RegExp(`^${glob.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, "i").test(value)));
  })) return false;
  const flags = c.isUrlFilterCaseSensitive ? "" : "i";
  if (c.urlFilter && !new RegExp(urlFilterRegex(c.urlFilter), flags).test(req.url)) return false;
  if (c.regexFilter && !new RegExp(c.regexFilter, flags).test(req.url)) return false;
  return true;
}
const RANK = {allow: 4, allowAllRequests: 4, block: 3, upgradeScheme: 2, redirect: 1};
function outcome(all, req) {
  const hits = all.filter((r) => r.action.type !== "modifyHeaders" && matches(r, req))
    .sort((a, b) => b.priority - a.priority || RANK[b.action.type] - RANK[a.action.type]);
  let hit = hits[0] || null;
  if (req.frame) {
    const frameHits = all.filter((r) => r.action.type === "allowAllRequests" && matches(r, req.frame));
    const top = frameHits.sort((a, b) => b.priority - a.priority)[0];
    if (top && (!hit || hit.priority <= top.priority)) return "allow";
  }
  return hit ? (hit.action.type === "allowAllRequests" ? "allow" : hit.action.type) : "none";
}
function headerRules(all, req) {
  const allows = all.filter((r) => /^allow/.test(r.action.type) && matches(r, req)).map((r) => r.priority);
  if (req.frame) allows.push(...all.filter((r) => r.action.type === "allowAllRequests" && matches(r, req.frame)).map((r) => r.priority));
  const ceiling = allows.length ? Math.max(...allows) : -Infinity;
  return all.filter((r) => r.action.type === "modifyHeaders" && r.priority > ceiling && matches(r, req));
}
const withPriority = (rules, priority) => rules.map((r, i) => ({id: i + 1, priority, ...r}));
/** Compile ABP text as the build does for one list ("easyprivacy" or "easylist"): its own block / allow pair. */
function compileText(text, list = "easyprivacy") {
  const c = abp.compileFilters(text);
  const pri = dnr.FILTER_PRIORITY[list];
  return [...withPriority(c.block, pri.block), ...withPriority(c.important, dnr.PRIORITY.filterImportant), ...withPriority(c.allow, pri.allow)];
}
const strips = (all, req) => headerRules(all, req).some((r) => r.action.requestHeaders && r.action.requestHeaders.some((h) => h.header === "cookie"));

// ---- ABP -> DNR conversion ----
test("filter conversion: patterns, options, types and party map onto DNR conditions", () => {
  const p = (line) => abp.parseLine(line);
  assert.deepEqual(p("/g/collect?").condition, {urlFilter: "/g/collect?", isUrlFilterCaseSensitive: false});
  assert.equal(p("||tracker.example^").domain, "tracker.example");
  assert.deepEqual(p("||cdn.example/px.gif$image,third-party").condition,
    {resourceTypes: ["image"], domainType: "thirdParty", urlFilter: "||cdn.example/px.gif", isUrlFilterCaseSensitive: false});
  assert.deepEqual(p("/stats.js$~third-party,script").condition.domainType, "firstParty");
  assert.deepEqual(p("/ads/$domain=a.example|~b.a.example").condition.initiatorDomains, ["a.example"]);
  assert.deepEqual(p("/ads/$domain=a.example|~b.a.example").condition.excludedInitiatorDomains, ["b.a.example"]);
  assert.deepEqual(p("/x.js$~script").condition.excludedResourceTypes, ["main_frame", "script"]);
  assert.deepEqual(p("/x$xhr,subdocument,beacon").condition.resourceTypes, ["ping", "sub_frame", "xmlhttprequest"]);
  assert.deepEqual(p("/x$method=post|~get").condition.requestMethods, ["post"]);
  assert.equal(p("/Track$match-case").condition.isUrlFilterCaseSensitive, true);
  assert.equal(p("||x.example/x$important").important, true);
  assert.equal(p("**/pixel*").condition.urlFilter, "/pixel");
  // Regular expressions: kept when RE2 can run them, refused otherwise.
  assert.equal(p("/^https?:\\/\\/[a-z]+\\.example\\/t\\.js/$script").condition.regexFilter, "^https?:\\/\\/[a-z]+\\.example\\/t\\.js");
  assert.match(p("/(?=lookahead)x/").drop, /RE2/);
  // Not network filters at all.
  for (const line of ["! comment", "[Adblock Plus 2.0]", "example.com##.ad", "##.banner", "example.com#@#.ad", "example.com#?#div:-abp-has(.ad)", "example.com#$#abort-on-property-read x", "example.com##+js(nobab)"]) {
    assert.equal(p(line), null, line);
  }
});

test("filter conversion: what DNR cannot express is dropped with a reason, never broadened", () => {
  const p = (line) => abp.parseLine(line);
  assert.match(p("||site.example^$document").drop, /navigations are never blocked/);
  assert.match(p("/ad.js$popup").drop, /popup/);
  assert.deepEqual(p("||x.example^$csp=script-src 'none'").action,
    {type: "modifyHeaders", responseHeaders: [{header: "content-security-policy", operation: "append", value: "script-src 'none'"}]});
  assert.match(p("||x.example^$csp=report-uri https://third.example/report").drop, /csp/);
  assert.match(p("||x.example^$removeparam=utm").drop, /removeparam/);
  assert.match(p("/ads$domain=example.*").drop, /entity/);
  assert.match(p("/ads$frobnicate").drop, /unknown option/);
  assert.match(p("@@||x.example^$elemhide").drop, /cosmetic-only/);
  assert.match(p("$third-party").drop, /every request/);
  assert.match(p("/ünïcode/").drop, /non-ASCII/);
  // A domain list with a usable entry and an entity entry keeps the usable one only if that cannot widen it.
  assert.deepEqual(p("/ads$domain=a.example|b.*").condition.initiatorDomains, ["a.example"], "narrower is fine");
  assert.match(p("/ads$domain=a.example|~b.*").drop, /entity/, "losing an exclusion would widen it");
  assert.match(p("/ads$domain=~b.*").drop, /entity/);
});

test("filter conversion: host-only filters fold into requestDomains, exceptions become plain allow (never allowAllRequests), $badfilter removes", () => {
  const text = ["||a.example^", "||b.example^", "||c.example^$third-party", "/collect?v=", "@@||ok.example/collect?v=", "@@||news.example^$document",
    "/drop-me.js", "/drop-me.js$badfilter", "||e.example^$script,important"].join("\n");
  const c = abp.compileFilters(text);
  const folded = c.block.find((r) => r.condition.requestDomains && !r.condition.domainType);
  assert.deepEqual(folded.condition.requestDomains, ["a.example", "b.example"]);
  assert.ok(c.block.find((r) => r.condition.domainType === "thirdParty" && r.condition.requestDomains[0] === "c.example"));
  assert.ok(!c.block.some((r) => r.condition.urlFilter === "/drop-me.js"), "$badfilter disables its twin");
  assert.equal(c.stats.dropped["disabled by $badfilter"], 1);
  assert.deepEqual(c.allow.map((r) => r.action.type), ["allow", "allow"]);
  const doc = c.allow.find((r) => r.condition.initiatorDomains);
  assert.deepEqual(doc.condition, {initiatorDomains: ["news.example"]}, "$document: the host's own requests, at the list's exception tier only");
  assert.equal(c.important.length, 1);
  assert.equal(c.stats.network, 9);
  assert.equal(c.stats.suspicious, 0);
  const narrow = compileText("||collector.example^|");
  const exceptRoot = compileText("||collector.example^\n@@||collector.example^|");
  for (const host of ["collector.example", "sub.collector.example"]) {
    assert.equal(outcome(narrow, {url: `https://${host}/`, type: "image"}), "block");
    assert.equal(outcome(exceptRoot, {url: `https://${host}/`, type: "image"}), "allow");
    for (const tail of ["/asset.js", "/?v=1", ":8443/"]) {
      const req = {url: `https://${host}${tail}`, type: "image"};
      assert.equal(outcome(narrow, req), "none", "the native end anchor restricts a block");
      assert.equal(outcome(exceptRoot, req), "block", "an end-anchored exception cannot release arbitrary host traffic");
    }
  }
});

test("hostile list lines: unanchored exceptions and $important filters are dropped and counted, never allow-everything", () => {
  const bypass = ["@@||*^$document", "@@^$document", "@@|http$document", "@@/./$document", "@@|https://$all", "@@*$document", "@@||com^$document",
    "@@||co.uk^$document", "@@/ads.js", "@@/ads.js$domain=co.uk", "@@/ads.js$domain=~site.example", "/.*/$important", "|http$important", "@@||site.example/x/*$document"];
  for (const line of bypass) {
    const r = abp.parseLine(line);
    assert.ok(r && r.drop && r.suspicious, `${line} -> ${JSON.stringify(r)}`);
  }
  const c = abp.compileFilters(["/collect?v=", ...bypass, "@@||fine.example/collect?v=", "@@/ads.js$domain=site.example", "@@||whole.example^$all"].join("\n"));
  assert.equal(c.stats.suspicious, bypass.length);
  assert.equal(c.stats.suspiciousLines.length, bypass.length);
  assert.ok(c.allow.every((r) => r.action.type === "allow"), "never allowAllRequests");
  assert.ok(c.allow.every((r) => r.condition.requestDomains || r.condition.initiatorDomains || /^\|\|[a-z0-9.-]+\.[a-z]+/.test(r.condition.urlFilter || "")), "every exception is anchored to a host");
  // In the model: none of them lets an ordinary tracker request through.
  const all = compileText(["/collect?v=", ...bypass].join("\n"));
  for (const initiator of ["news.example", "shop.example"]) {
    const frame = {url: `https://${initiator}/`, type: "main_frame"};
    assert.equal(outcome(all, {url: "https://t.example/collect?v=2", initiator, type: "image", frame}), "block", initiator);
  }
  // $all allows requests to that host only.
  const allRule = c.allow.find((r) => r.condition.requestDomains && r.condition.requestDomains.includes("whole.example"));
  assert.ok(allRule && !allRule.condition.initiatorDomains);
});

test("exception precedence: a list's @@ lifts its own filters, never $important, host lists, threats, or your rules", () => {
  const filters = compileText(["/collect?v=", "@@||shop.example/collect?v=", "||ads.example/banner$important", "@@||ads.example/banner", "@@||news.example^$document",
    "@@||evil.example^", "@@||listed.example^"].join("\n"), "easylist");
  const threat = dnr.compileList("threats", ["evil.example"], {warningUrl: "chrome-extension://danbhmcinakkkkbobacafgidgkfibfmg/warning.html"}).rules;
  const list = dnr.compileList("trackers", ["listed.example"]).rules;
  const user = dnr.compileUserState([{id: "u", kind: "request", action: "block", site: "shop.example", host: "shop.example", path: "/collect", types: ["xmlhttprequest"]}], [], 0).rules;
  const all = [...filters, ...threat, ...list, ...user];
  const req = (url, initiator, type = "xmlhttprequest", extra = {}) => ({url, initiator, type, ...extra});
  assert.equal(outcome(all, req("https://blog.example/collect?v=2&tid=1", "blog.example")), "block");
  assert.equal(outcome(all, req("https://shop.example/collect?v=2", "shop.example", "image")), "allow", "the list's own exception");
  assert.equal(outcome(all, req("https://shop.example/collect?v=2", "shop.example")), "block", "your block rule beats the list's exception");
  assert.equal(outcome(all, req("https://ads.example/banner", "x.example", "image")), "block", "$important beats @@");
  assert.equal(outcome(all, req("https://evil.example/x.js", "x.example", "script")), "block", "@@ never unblocks a threat host");
  assert.equal(outcome(all, req("https://listed.example/x.js", "x.example", "script")), "block", "@@ never unblocks a host-list entry");
  // $document exceptions lift that list's URL filters for the page's own requests, not the host lists or threats.
  const frame = req("https://news.example/", undefined, "main_frame");
  assert.equal(outcome(all, req("https://news.example/collect?v=1", "news.example", "ping", {frame})), "allow");
  assert.equal(outcome(all, req("https://listed.example/p.gif", "news.example", "image", {frame})), "block");
  assert.equal(outcome(all, req("https://evil.example/p.gif", "news.example", "image", {frame})), "block");
});

test("exception precedence across lists: EasyList's @@ never lifts EasyPrivacy, hand-written or beacon blocks", () => {
  const easyprivacy = compileText("/collect?v=\n/pixel.gif", "easyprivacy");
  const easylist = compileText(["/banner.png", "@@||shop.example^$document", "@@||shop.example/collect?v=", "@@||cdn.example/fs.js", "@@||t.example/pixel.gif"].join("\n"), "easylist");
  const hand = [...dnr.compileHand("replay"), ...dnr.compileHand("fp-trackers")];
  const {beacons} = dnr.compilePrivacy();
  const all = [...easyprivacy, ...easylist, ...hand, ...beacons];
  const frame = {url: "https://shop.example/", type: "main_frame"};
  const at = (url, type) => outcome(all, {url, initiator: "shop.example", type, frame});
  assert.equal(at("https://shop.example/banner.png", "image"), "allow", "EasyList's $document exception lifts EasyList's own filter on that site");
  assert.equal(at("https://shop.example/collect?v=2", "xmlhttprequest"), "block", "but not EasyPrivacy's");
  assert.equal(outcome(all, {url: "https://t.example/pixel.gif", initiator: "x.example", type: "image"}), "block", "nor an EasyPrivacy block named exactly");
  assert.equal(at("https://cdn.example/s/fs.js", "script"), "block", "nor a hand-written session-replay filter");
  assert.equal(at("https://collector.example/e", "ping"), "block", "nor third-party beacon blocking");
  // The other direction is documented: EasyPrivacy's exceptions sit above EasyList's blocks on one ladder.
  const ep = compileText("@@||shop.example/banner.png", "easyprivacy");
  assert.equal(outcome([...easylist, ...ep], {url: "https://shop.example/banner.png", initiator: "x.example", type: "image"}), "allow");
});

test("exception precedence: no list @@ reaches cookie stripping, bounce stripping, parameter stripping, unwrapping or the Referrer-Policy fix", () => {
  const lists = [...compileText(["@@||facebook.com^$document", "@@||www.facebook.com/plugins/", "@@||t.co^", "@@||news.example^$document", "@@||news.example/a?", "@@||www.google.com/url?"].join("\n"), "easylist"),
    ...compileText(["@@||facebook.com^$all", "@@||news.example/a?", "@@||www.google.com^$document"].join("\n"), "easyprivacy")];
  const {cookies, bounce, referrer} = dnr.compilePrivacy();
  const all = [...lists, ...cookies, ...bounce, ...referrer, ...dnr.compileParams(), ...dnr.compileLinks(UNWRAP)];
  assert.ok(strips(all, {url: "https://www.facebook.com/plugins/like.php", initiator: "news.example", type: "sub_frame"}), "tracker-host cookies still stripped");
  assert.ok(strips(all, {url: "https://t.co/AbC", initiator: "news.example", type: "main_frame"}), "bounce cookies still stripped");
  assert.equal(outcome(all, {url: "https://news.example/a?utm_source=x", initiator: "news.example", type: "main_frame"}), "redirect", "parameters still stripped");
  assert.equal(outcome(all, {url: "https://www.google.com/url?q=https%3A%2F%2Fexample.org", initiator: "www.google.com", type: "main_frame"}), "redirect", "unwrapping still on");
  assert.ok(headerRules(all, {url: "https://news.example/", type: "main_frame"}).some((r) => r.action.responseHeaders && r.action.responseHeaders[0].header === "referrer-policy"));
  // An ordinary resource exception keeps its cookie-removal pair; Relaxed is separate explicit consent.
  const exc = dnr.compileUserState([], [{id: "e", site: "news.example", host: "www.facebook.com", path: "/plugins/*", type: "sub_frame", expiresAt: Date.now() + 60000}], Date.now()).rules;
  assert.ok(strips([...all, ...exc], {url: "https://www.facebook.com/plugins/like.php", initiator: "news.example", type: "sub_frame"}), "timed exception keeps independent credential protection");
  const relaxed = dnr.compileModes({sites: {"news.example": "relaxed"}}).rules;
  assert.ok(!strips([...all, ...relaxed], {url: "https://www.facebook.com/plugins/like.php", initiator: "news.example", type: "sub_frame", frame: {url: "https://news.example/", type: "main_frame"}}), "Relaxed lifts stripping");
});

test("timed exceptions and Relaxed sites win over URL filters; the threat list is not overridable by either", () => {
  const filters = compileText("/collect?v=\n/fp/tags.js");
  const threat = dnr.compileList("threats", ["evil.example"], {warningUrl: "chrome-extension://danbhmcinakkkkbobacafgidgkfibfmg/warning.html"}).rules;
  const exc = dnr.compileUserState([], [{id: "e", site: "shop.example", host: "shop.example", path: "/collect", type: "xmlhttprequest", expiresAt: Date.now() + 60000}], Date.now()).rules;
  const relaxed = dnr.compileModes({sites: {"bank.example": "relaxed"}}).rules;
  const all = [...filters, ...threat, ...exc, ...relaxed];
  assert.equal(outcome(all, {url: "https://shop.example/collect?v=2", initiator: "shop.example", type: "xmlhttprequest"}), "allow");
  const frame = {url: "https://www.bank.example/login", type: "main_frame"};
  assert.equal(outcome(all, {url: "https://www.bank.example/fp/tags.js?org_id=1", initiator: "www.bank.example", type: "script", frame}), "allow");
  assert.equal(outcome(all, {url: "https://evil.example/x.js", initiator: "www.bank.example", type: "script", frame}), "block");
  assert.equal(outcome(all, {url: "https://other.example/fp/tags.js", initiator: "other.example", type: "script"}), "block");
});

test("hand-written fingerprinting, session-replay and first-party tracker filters hit vendor paths, not ordinary assets", () => {
  const rules = [...dnr.compileHand("replay"), ...dnr.compileHand("fp-trackers")];
  const hit = (url, type = "script") => outcome(rules, {url, initiator: "shop.example", type}) === "block";
  for (const url of ["https://metrics.shop.example/web/v3/abc?apiKey=AbCdEf123456&version=3&loaderVersion=3.11.0", "https://cdn.jsdelivr.net/npm/@fingerprintjs/fingerprintjs@4/dist/fp.min.js",
    "https://shop.example/hotjar-123456.js?sv=7", "https://shop.example/s/fs.js", "https://shop.example/static/array.js", "https://sgtm.shop.example/x7.js?id=GTM-ABC123",
    "https://shop.example/events.js?sdkid=C1&lib=ttq"]) assert.ok(hit(url), url);
  // Fingerprint.com's v4 agent, served first-party under random paths (as on its own demo)
  assert.ok(hit("https://shop.example/DBqbMN7zXxwl4Ei8/web/v4/jxtiFTDnTOrUU9NryTqx?ci=jsl/4.1.6"), "v4 loader");
  assert.ok(hit("https://shop.example/DBqbMN7zXxwl4Ei8?region=us&ci=js/4.1.6-beta.5&q=jxtiFTDnTOrUU9NryTqx", "xmlhttprequest"), "v4 identification, ci not first");
  assert.ok(hit("https://metrics.shop.example/?ci=js/3.11.2", "xmlhttprequest"), "v3 identification");
  assert.ok(!hit("https://shop.example/web/v2/docs/getting-started"), "an ordinary versioned path");
  assert.ok(!hit("https://shop.example/search?ci=jsx&q=react", "xmlhttprequest"), "a ci parameter that is not the agent's");
  assert.ok(hit("https://shop.example/fp/tags?org_id=abc&session_id=1", "image"));
  assert.ok(hit("https://shop.example/tr/?id=1234567890&ev=PageView", "image"));
  assert.ok(hit("https://shop.example/proxy/tr?id=1234567890&ev=CustomVendorEvent", "ping"), "legacy custom event coverage is retained");
  assert.ok(hit("https://shop.example/proxy/i/v0/e/?v=1", "xmlhttprequest"), "a collector under a proxy path is still blocked");
  assert.ok(!hit("https://shop.example/preview?target=https://site.example/tr/?id=1234567890&ev=PageView", "image"), "tracker-looking query values are not actual collector paths");
  assert.ok(!hit("https://shop.example/example?code=/i/v0/e/", "xmlhttprequest"), "documentation/query content is not an event request");
  for (const url of ["https://shop.example/static/app.js", "https://shop.example/s/fonts.js", "https://shop.example/api/event", "https://shop.example/tracking/order?id=1"]) assert.ok(!hit(url), url);
  for (const rule of rules) assert.equal(rule.priority, dnr.PRIORITY.hand);
});

test("ad-block recovery: Admiral is stopped by its server on any domain it rotates to, and on the domains already seen", () => {
  const rules = dnr.compileHand("ad-recovery");
  const hit = (url, server, type = "script") => outcome(rules, {url, initiator: "weather.example", type, ...(server ? {responseHeaders: {server}} : {})}) === "block";
  assert.ok(hit("https://freshname.example/static/js/o51yc4r3a/kyx", "hoothoot/3105853112"), "a domain nobody has listed");
  assert.ok(hit("https://freshname.example/iaz44kwy2ijugr672z7tlw58", "hoothoot/3105853112", "xmlhttprequest"));
  for (const host of ["almostunited.com", "cantpass.com", "succeedscene.com", "tenfashions.com"])
    for (const type of ["script", "xmlhttprequest", "ping"]) assert.ok(hit(`https://${host}/x`, null, type), `${host} ${type} before it answers`);
  // EasyList allows succeedscene.com scripts as a decoy; the hand rule outranks that allow, so no id leaves by name.
  const decoy = {id: 900, priority: dnr.PRIORITY.easylistAllow, action: {type: "allow"}, condition: {urlFilter: "||succeedscene.com^", resourceTypes: ["script"]}};
  assert.equal(outcome([...rules, decoy], {url: "https://succeedscene.com/admr/main.ads-lazy.js", initiator: "weather.example", type: "script"}), "block");
  assert.ok(!hit("https://cdn.example/app.js", "nginx"));
  assert.ok(!hit("https://cdn.example/app.js", "AmazonS3"));
  assert.ok(!hit("https://cdn.example/app.js", null));
  assert.ok(!hit("https://freshname.example/page", "hoothoot/1", "main_frame"), "never a page navigation");
  for (const rule of rules) assert.equal(rule.priority, dnr.PRIORITY.hand);
  const relaxed = dnr.compileModes({sites: {"weather.example": "relaxed"}}).rules;
  assert.equal(outcome([...rules, ...relaxed], {url: "https://almostunited.com/x", initiator: "weather.example", type: "script", frame: {url: "https://weather.example/", type: "main_frame"}}), "allow", "Relaxed lifts it");
});

test("measurement: embedded players and bystander sites stop reporting; the services opened directly are left alone", () => {
  const rules = dnr.compileHand("measurement");
  const hit = (url, top, type = "xmlhttprequest", initiator = new URL(url).hostname) => outcome(rules, {url, top, initiator, type}) === "block";
  // A player's frame on another site: first party to itself, so the rule goes by the page at the top.
  assert.ok(hit("https://www.youtube.com/youtubei/v1/log_event?alt=json", "news.example"));
  assert.ok(hit("https://www.youtube.com/api/stats/qoe?cpn=x&docid=y", "news.example"));
  assert.ok(hit("https://gue1-spclient.spotify.com/gabo-receiver-service/public/v3/events", "news.example"));
  assert.ok(!hit("https://www.youtube.com/youtubei/v1/log_event?alt=json", "youtube.com"));
  assert.ok(!hit("https://gue1-spclient.spotify.com/gabo-receiver-service/public/v3/events", "spotify.com"));
  for (const url of ["https://www.youtube.com/youtubei/v1/player", "https://www.youtube.com/youtubei/v1/next", "https://gue1-spclient.spotify.com/metadata/4/episode/x"])
    assert.ok(!hit(url, "news.example"), `${url} is what playback needs`);
  assert.ok(hit("https://firebaseinstallations.googleapis.com/v1/projects/w/installations", "weather.example", "xmlhttprequest", "weather.example"));
  assert.ok(hit("https://firebaseremoteconfig.googleapis.com/v1/projects/w/namespaces/firebase:fetch", "weather.example", "xmlhttprequest", "weather.example"));
  assert.ok(!hit("https://firebaseinstallations.googleapis.com/v1/projects/w/installations", "app.web.app", "xmlhttprequest", "app.web.app"));
  assert.ok(!hit("https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", "weather.example", "xmlhttprequest", "weather.example"), "Firebase sign-in is not touched");
  assert.ok(hit("https://www.surveywriter.net/in/survey/a/b", "med.example", "script", "med.example"));
  assert.ok(!hit("https://www.surveywriter.net/in/survey/a/b", "surveywriter.net", "sub_frame"), "a survey opened on its own site works");
  assert.ok(hit("https://api.surveysparrow.com/api/internal/spotcheck/widget/x/properties", "sports.example", "xmlhttprequest", "sports.example"));
  assert.ok(!hit("https://forms.surveysparrow.com/s/form", "sports.example", "sub_frame", "sports.example"), "a form a site embeds stays");
  assert.ok(hit("https://featureassets.org/v1/initialize?k=client-x", "design.example", "xmlhttprequest", "design.example"));
  assert.ok(!hit("https://featureassets.org/v1/initialize?k=client-x", "bloomberg.com", "xmlhttprequest", "bloomberg.com"), "the lists' exception on bloomberg.com stands");
  assert.ok(!hit("https://s.youtube.com/api/stats/playback?cpn=x", "news.example"), "so does the one for s.youtube.com");
  assert.ok(hit("https://prodregistryv2.org/v1/rgstr?k=client-x&sid=y", "design.example", "xmlhttprequest", "design.example"));
  assert.ok(hit("https://l7ox5un97g.execute-api.us-west-2.amazonaws.com/sqs/send/q", "deals.example", "xmlhttprequest", "deals.example"));
  assert.ok(!hit("https://other.execute-api.us-west-2.amazonaws.com/sqs/send/q", "deals.example", "xmlhttprequest", "deals.example"), "other sites' APIs are not guessed at");
  assert.ok(hit("https://kinesis.us-east-1.amazonaws.com/", "sports.example", "xmlhttprequest", "sports.example"));
  assert.ok(hit("https://cognito-identity.us-east-1.amazonaws.com/", "247sports.com", "xmlhttprequest", "247sports.com"));
  assert.ok(!hit("https://cognito-identity.us-east-1.amazonaws.com/", "app.example", "xmlhttprequest", "app.example"), "Cognito signs people in elsewhere");
  assert.ok(hit("https://capture.navattic.com/api/enrichment?projectId=x", "saas.example"));
  assert.ok(!hit("https://x-station-ono.amagi.tv/ts-us-w2-n2/beacon/x/y/z?bcn=1&redirect_url=s&user_id=b", "station.example", "xmlhttprequest", "station.example"), "stitched streams fetch each segment through their beacon address");
  for (const rule of rules) {
    assert.equal(rule.priority, dnr.PRIORITY.hand);
    assert.ok(!rule.condition.resourceTypes.includes("main_frame"));
    assert.ok(!rule.condition.regexFilter, "regex rules are scarce; this set needs none");
  }
});

test("product content: the shopper's id and visit id are cut from the request, which still goes", () => {
  const rules = dnr.compileEmbedParams();
  const act = (url) => outcome(rules, {url, initiator: "shop.example", top: "shop.example", type: "xmlhttprequest"});
  assert.equal(act("https://content.syndigo.com/page/a/p1.json?u=3D23F9B8-FF5A&siteid=a&visitid=E862971D"), "redirect");
  assert.equal(act("https://content.syndigo.com/page/a/p1.json?siteid=a&pageid=p1"), "none");
  const cut = rules.filter((r) => r.condition.requestDomains.includes("content.syndigo.com"));
  for (const rule of cut) assert.deepEqual(rule.action.redirect.transform.queryTransform.removeParams, ["u", "visitid"]);
});

test("an embedded radio player's lookups go without the listener's install id; TuneIn itself is not touched", () => {
  const rules = dnr.compileEmbedParams();
  const act = (url, top) => outcome(rules, {url, initiator: "tunein.com", top, type: "xmlhttprequest"});
  assert.equal(act("https://api.platform.prod.us-west-2.tunein.com/profiles/s310584?serial=90e61886", "news.example"), "redirect");
  assert.equal(act("https://api.platform.prod.us-west-2.tunein.com/profiles/s310584", "news.example"), "none");
  assert.equal(act("https://api.platform.prod.us-west-2.tunein.com/profiles/s310584?serial=90e61886", "tunein.com"), "none");
});

test("a help centre's search stylesheet loads without Coveo's per-browser key", () => {
  const rules = dnr.compileEmbedParams();
  const act = (url, type = "stylesheet") => outcome(rules, {url, initiator: "help.example", top: "help.example", type});
  assert.equal(act("https://static.cloud.coveo.com/searchui/v2.1/css/CoveoFullSearch.min.css?portal=89&theme=19&c=2f70"), "redirect");
  assert.equal(act("https://static.cloud.coveo.com/searchui/v2.1/css/CoveoFullSearch.min.css?portal=89&theme=19"), "none");
  assert.equal(act("https://static.cloud.coveo.com/searchui/v2.1/js/CoveoJsSearch.min.js?c=2f70", "script"), "none");
});

test("experiment lookups: HuffPost's question to its parent company goes under one id for everyone, and still goes", () => {
  const rules = dnr.compileEmbedParams();
  const act = (url, top = "huffpost.example") => outcome(rules, {url, initiator: top, top, type: "xmlhttprequest"});
  assert.equal(act("https://abeagle-public.buzzfeed.com/v3/experiment_variants?experiment_names=a%2Cb&user_id=x9"), "redirect");
  assert.equal(act("https://abeagle-public.buzzfeed.com/v3/experiment_variants?user_id=x9"), "redirect");
  assert.equal(act("https://abeagle-public.buzzfeed.com/v3/experiment_variants?experiment_names=a"), "none");
  for (const rule of rules.filter((r) => r.condition.requestDomains.includes("buzzfeed.com")))
    assert.deepEqual(rule.action.redirect.transform.queryTransform, {addOrReplaceParams: [{key: "user_id", value: "00000000-0000-4000-8000-000000000000", replaceOnly: true}]});
  assert.equal(act("https://abeagle-public.buzzfeed.com/v3/experiment_variants?user_id=x9", "buzzfeed.com"), "none", "BuzzFeed's own pages are not touched");
  assert.equal(outcome(dnr.compileHand("measurement"), {url: "https://abeagle-public.buzzfeed.com/v3/experiment_variants?user_id=x9", initiator: "huffpost.example", top: "huffpost.example", type: "xmlhttprequest"}), "none");
  for (const rule of rules) assert.ok(!rule.condition.urlFilter.startsWith("/") || /\*[?&]|\/[?&]/.test(rule.condition.urlFilter), `${rule.condition.urlFilter} matches the name wherever it stands in the query`);
});

test("embedded players on other sites: their frames' own requests go without cookies, and their playback reports stop", () => {
  const rules = dnr.compilePrivacy({}).cookies;
  const inFrame = (url, top, type = "xmlhttprequest") => strips(rules, {url, initiator: new URL(url).hostname, top, type});
  assert.ok(inFrame("https://www.youtube.com/embed/establish_zw", "news.example"));
  assert.ok(inFrame("https://www.youtube.com/s/player/x/base.js", "news.example", "script"));
  assert.ok(inFrame("https://player.vimeo.com/video/1/outro", "saas.example"));
  assert.ok(inFrame("https://open.spotify.com/embed-legacy/x", "news.example"));
  assert.ok(!inFrame("https://www.youtube.com/youtubei/v1/player", "youtube.com"), "YouTube itself keeps its cookies");
  assert.ok(!inFrame("https://www.youtube.com/embed/x", "docs.google.com", "sub_frame"), "so do Google's own pages");
  assert.ok(!inFrame("https://accounts.google.com/o/oauth2/x", "news.example"), "signing in is untouched");
  const hand = dnr.compileHand("measurement");
  const hit = (url, top) => outcome(hand, {url, initiator: "youtube.com", top, type: "xmlhttprequest"}) === "block";
  for (const path of ["api/stats/playback?cpn=x", "api/stats/watchtime?cpn=x", "youtubei/v1/video_stats"]) {
    assert.ok(hit(`https://www.youtube-nocookie.com/${path}`, "news.example"), path);
    assert.ok(hit(`https://www.youtube.com/${path}`, "news.example"), path);
    assert.ok(!hit(`https://www.youtube.com/${path}`, "youtube.com"), `${path} on YouTube keeps the watch history`);
  }
  const frame = (url, top) => outcome(hand, {url, initiator: "edge-auth.microsoft.com", top, type: "xmlhttprequest"}) === "block";
  assert.ok(frame("https://edge-auth.microsoft.com/metric", "news.example"), "sent from inside the prompt's frame");
  assert.ok(!frame("https://edge-auth.microsoft.com/metric", "microsoft.com"));
  assert.ok(!hit("https://edge-auth.microsoft.com/v0.5/signinprompt?uuid=x", "news.example"), "the sign-in prompt stays");
});

test("embedded players: a share id is cut from the frame's address, and only the share id", () => {
  const rules = dnr.compileEmbedParams();
  const act = (url, type = "sub_frame") => outcome(rules, {url, initiator: "news.example", top: "news.example", type});
  assert.equal(act("https://www.youtube-nocookie.com/embed/xgz5bkhrZDY?si=HJg9Ux"), "redirect");
  assert.equal(act("https://www.youtube.com/embed/xgz5bkhrZDY?rel=0&si=HJg9Ux"), "redirect");
  assert.equal(act("https://open.spotify.com/embed/episode/4rOoJ6?utm_source=generator&si=ab12"), "redirect");
  assert.equal(act("https://www.youtube.com/embed/xgz5bkhrZDY?rel=0"), "none");
  assert.equal(act("https://www.youtube.com/watch?v=x&si=ab12"), "none", "pages are cleaned by the navigation rules, not these");
  assert.equal(act("https://www.youtube.com/embed/x?si=ab12", "main_frame"), "none");
  assert.equal(act("https://player.example/embed/x?si=ab12"), "none");
  assert.equal(act("https://everlit.audio/embeds/artl_agLNU?eut=01a243bc&ui_title_intro=Listen"), "redirect");
  assert.equal(act("https://everlit.audio/embeds/artl_agLNU?ui_title_intro=Listen"), "none");
  assert.deepEqual(rules.map((r) => r.id), rules.map((_, i) => i + 1));
  for (const rule of rules.filter((r) => r.condition.requestDomains.includes("youtube.com"))) assert.deepEqual(rule.action.redirect.transform.queryTransform.removeParams, ["si"]);
});

test("live TV with stitched-in ads: the device id is cut from the stream's address, and the stream stays", () => {
  const rules = dnr.compileEmbedParams();
  const act = (url, type = "xmlhttprequest") => outcome(rules, {url, initiator: "station.example", top: "station.example", type});
  assert.equal(act("https://x-station-ono.amagi.tv/ts/playlist/x/playlist.m3u8?ads.did=c92179&ads.dnt=0"), "redirect");
  assert.equal(act("https://cdn-uw2-prod.tsv2.amagi.tv/linear/x/playlist.m3u8?did=c92179&rdid=c92179"), "redirect");
  assert.equal(act("https://x-station-ono.amagi.tv/ts/playlist/x/playlist.m3u8?ads.dnt=0"), "none");
  assert.equal(act("https://x-station-ono.amagi.tv/240p/seg_1.ts"), "none");
  assert.equal(act("https://api.example/v1/devices?did=c92179"), "none", "the names are only cut on the stream host");
  const cut = rules.filter((r) => r.condition.requestDomains.includes("amagi.tv"));
  for (const rule of cut) assert.deepEqual(rule.action.redirect.transform.queryTransform.removeParams, ["ads.did", "ads.rdid", "did", "rdid"], "one redirect removes them all");
  assert.equal(act("https://foxvideo-fts.akamaized.net/live/exp=1~acl=/*~hmac=ab/kdfw/index.m3u8?device_id=5c909cb8&vcid2=5c909cb8&hdnts=x"), "redirect");
  assert.equal(act("https://foxvideo-fts.global.ssl.fastly.net/exp=1~hmac=ab/live/kdfw/index.m3u8?device_id=5c909cb8"), "redirect", "the same stream on its second address");
  assert.equal(act("https://foxvideo-fts.akamaized.net/live/exp=1~acl=/*~hmac=ab/kdfw/index_4_4789.ts"), "none");
  assert.equal(act("https://other.akamaized.net/live/index.m3u8?device_id=5c909cb8"), "none", "only Fox's stream host");
});

test("embedded players that stay: Spotify and audio-narration frames from other sites go without cookies", () => {
  const rules = dnr.compilePrivacy({}).cookies;
  assert.ok(strips(rules, {url: "https://open.spotify.com/embed/show/4rOoJ6", initiator: "news.example", type: "sub_frame"}));
  assert.ok(strips(rules, {url: "https://everlit.audio/embeds/artl_x", initiator: "news.example", type: "sub_frame"}));
  assert.ok(strips(rules, {url: "https://player.vimeo.com/video/76979871", initiator: "saas.example", type: "sub_frame"}));
  assert.ok(!strips(rules, {url: "https://open.spotify.com/embed/show/4rOoJ6", initiator: "spotify.com", type: "sub_frame"}));
  assert.ok(!strips(rules, {url: "https://accounts.spotify.com/authorize", initiator: "news.example", type: "main_frame"}), "signing in with Spotify keeps its cookies");
});

// ---- link unwrapping ----
test("link unwrapping: known redirectors yield their destination", () => {
  const cases = [
    ["https://www.google.com/url?sa=t&url=https%3A%2F%2Fexample.org%2Fa%3Fb%3D1&usg=X", "https://example.org/a?b=1"],
    ["https://www.google.co.uk/url?q=https://example.org/&sa=U", "https://example.org/"],
    ["https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org%2Fp&h=AT0", "https://example.org/p"],
    ["https://l.instagram.com/?u=https%3A%2F%2Fexample.org&e=x", "https://example.org/"],
    ["https://out.reddit.com/t3_abc?url=https%3A%2F%2Fexample.org%2Fx&token=t", "https://example.org/x"],
    ["https://t.umblr.com/redirect?z=https%3A%2F%2Fexample.org&t=1", "https://example.org/"],
    ["https://away.vk.com/away.php?to=https%3A%2F%2Fexample.org&cc_key=", "https://example.org/"],
    ["https://www.youtube.com/redirect?event=video_description&redir_token=x&q=https%3A%2F%2Fexample.org%2Fv", "https://example.org/v"],
    ["https://slack-redir.net/link?url=https%3A%2F%2Fexample.org", "https://example.org/"],
    ["https://www.linkedin.com/redir/redirect?url=https%3A%2F%2Fexample.org&urlhash=x", "https://example.org/"],
    ["https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2F&rut=x", "https://example.org/"],
    ["https://disq.us/url?url=https%3A%2F%2Fexample.org%2Fa%3AAbCdEfGhIjKl&cuid=1", "https://example.org/a"],
    ["https://go.redirectingat.com/?id=1&url=https%3A%2F%2Fshop.example%2Fp", "https://shop.example/p"],
    ["https://www.bing.com/ck/a?!&&p=abc&u=a1" + Buffer.from("https://example.org/b?x=1").toString("base64url") + "&ntb=1", "https://example.org/b?x=1"],
    ["https://r.search.yahoo.com/_ylt=Aw/RV=2/RE=1/RO=10/RU=https%3a%2f%2fexample.org%2fy/RK=2/RS=x-", "https://example.org/y"],
    ["https://www.google.com/amp/s/example.org/news/story.amp", "https://example.org/news/story.amp"],
    ["https://l.messenger.com/l.php?u=https%3A%2F%2Fexample.org%2Fm&h=x", "https://example.org/m"],
    ["https://href.li/?https://example.org/h", "https://example.org/h"],
    ["https://mandrillapp.com/track/click/123/example.org?p=" + Buffer.from(JSON.stringify({p: JSON.stringify({u: 1, v: 1, url: "https://example.org/md", id: "x"})})).toString("base64url"), "https://example.org/md"],
    // IDN destination, a fragment, a double-encoded destination decoded exactly once
    ["https://www.google.com/url?q=https%3A%2F%2Fb%C3%BCcher.example%2F%23top", "https://xn--bcher-kva.example/#top"],
    ["https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fsearch%3Fq%3Da%252Fb", "https://example.org/search?q=a%2Fb"],
    // repeated parameter: the first usable value wins
    ["https://www.google.com/url?q=&q=https%3A%2F%2Fexample.org%2Ffirst&q=https%3A%2F%2Fevil.example", "https://example.org/first"],
  ];
  // Each from its own site (what the DNR rule's initiatorDomains and the click-time check require).
  const home = (input) => { const w = links.wrapperOf(input); return w.open ? "anywhere.example" : `www.${w.sites[0]}`; };
  for (const [input, want] of cases) assert.deepEqual(links.unwrap(input, {from: home(input)}).url, want, input);
  // Nested wrappers are unwrapped while each layer belongs to the site the click came from (or is open).
  const deep = (inner) => "https://www.google.com/url?q=" + encodeURIComponent(inner);
  assert.deepEqual(links.unwrap(deep(deep("https://example.org/deep")), {from: "www.google.com"}), {url: "https://example.org/deep", via: ["google", "google"]});
  const fb = deep("https://l.facebook.com/l.php?u=" + encodeURIComponent("https://example.org/deep"));
  assert.deepEqual(links.unwrap(fb, {from: "www.google.com"}), {url: "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org%2Fdeep", via: ["google"]},
    "Facebook's layer keeps Facebook's own check: the click did not come from Facebook");
  assert.deepEqual(links.unwrap(fb, {from: "www.facebook.com"}).error !== undefined, true, "and Google's outer layer is not unwrapped from Facebook");
  const aff = deep("https://www.awin1.com/cread.php?ued=" + encodeURIComponent("https://shop.example/p"));
  assert.deepEqual(links.unwrap(aff, {from: "www.google.com"}), {url: "https://shop.example/p", via: ["google", "awin"]}, "open affiliate layers unwrap anywhere");
});

test("link unwrapping keeps a redirector's own safety check for links that arrive from anywhere else", () => {
  const phish = "https://www.google.com/url?q=https%3A%2F%2Fevil.example%2Flogin";
  for (const from of [null, undefined, "mail.example", "outlook.live.com", "www.google.com.evil.example", "notgoogle.com"]) {
    assert.ok(links.unwrap(phish, {from}).error, String(from));
  }
  assert.equal(links.unwrap(phish, {from: "mail.google.com"}).url, "https://evil.example/login", "Google's own pages (Gmail too) are Google's site");
  for (const [url, from] of [["https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example", "evil.example"], ["https://www.linkedin.com/redir/redirect?url=https%3A%2F%2Fevil.example", "mail.example"],
    ["https://away.vk.com/away.php?to=https%3A%2F%2Fevil.example", "x.example"], ["https://www.youtube.com/redirect?q=https%3A%2F%2Fevil.example", "x.example"]]) {
    assert.ok(links.unwrap(url, {from}).error, url);
    assert.ok(!links.allowedFrom(links.wrapperOf(url), from));
  }
  for (const w of links.WRAPPERS) assert.ok(w.open ? w.sites.length === 0 : w.sites.length > 0, `${w.id} names its sites or is open`);
  assert.deepEqual(links.WRAPPERS.filter((w) => w.open).map((w) => w.id).sort(), ["awin", "hrefli", "mandrill", "rakuten", "ses", "skimlinks", "substack"], "only redirectors with no safety check of their own");
});

test("mail scanners: never unwrapped automatically; decoded for the interstitial only, IDN shown both ways", () => {
  const cases = [
    ["https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2Fdoc%3Fid%3D3&data=05%7C01&sdata=x&reserved=0", "safelinks", "https://example.org/doc?id=3"],
    ["https://urldefense.proofpoint.com/v2/url?u=https-3A__example.org_path_page-3Fa-3D1&d=DwMF&c=x", "proofpoint2", "https://example.org/path/page?a=1"],
    ["https://urldefense.com/v3/__https://example.org/a/b__;!!ABC!def$", "proofpoint3", "https://example.org/a/b"],
    ["https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fexample.org%2fp&c=E,1,x&typo=1", "barracuda", "https://example.org/p"],
    ["https://imsva91-ctp.trendmicro.com:443/wis/clicktime/v1/query?url=https%3a%2f%2fexample.org%2ft&umid=1&auth=x", "trendmicro", "https://example.org/t"],
  ];
  for (const [href, id, url] of cases) {
    for (const from of [null, "outlook.office.com", "www.google.com"]) assert.ok(links.unwrap(href, {from}).error, `${href} is not a tracker to unwrap`);
    const s = links.scanned(href);
    assert.equal(s.scanner.id, id);
    assert.equal(s.url, url);
    assert.equal(s.host, "example.org");
  }
  const mime = links.scanned("https://protect-eu.mimecast.com/s/AbCdEf?domain=example.org");
  assert.deepEqual([mime.scanner.id, mime.url, mime.host], ["mimecast", null, "example.org"], "Mimecast: host only, opened through the scanner");
  assert.equal(links.scanned("https://protect-eu.mimecast.com/s/AbCdEf?domain=javascript:alert(1)").host, null);
  assert.equal(links.scanned("https://nam02.safelinks.protection.outlook.com/?url=javascript%3Aalert(1)").url, null);
  assert.equal(links.scanned("https://example.org/?url=https://x.example"), null);
  const idn = links.scanned("https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2F%D0%B0%D1%80%D1%80%D3%8F%D0%B5.com%2F");
  assert.equal(idn.host, "xn--80ak6aa92e.com");
  assert.equal(links.unicodeHost(idn.host), "аррӏе.com");
  assert.equal(links.unicodeHost("example.org"), null);
  assert.equal(links.unicodeHost("xn--bcher-kva.example"), "bücher.example");
  // A tracker that leads to a scanner stops at the scanner.
  const viaGoogle = "https://www.google.com/url?q=" + encodeURIComponent(cases[0][0]);
  assert.equal(links.unwrap(viaGoogle, {from: "www.google.com"}).url, cases[0][0]);
});

test("link unwrapping refuses anything but an absolute http(s) destination, at any depth", () => {
  const bad = ["javascript:alert(1)", "javascript%3Aalert(1)", "data:text/html,<script>alert(1)</script>", "chrome-extension://danbhmcinakkkkbobacafgidgkfibfmg/popup.html",
    "file:///etc/passwd", "//example.org/x", "/relative", "https://user:pw@example.org/", "https://", " https://example.org", "https://exa\tmple.org", "https://ex\nample.org", "vbscript:x", "HTTPS:example.org"];
  for (const dest of bad) {
    for (const wrap of [(d) => `https://www.google.com/url?q=${encodeURIComponent(d)}`, (d) => `https://l.facebook.com/l.php?u=${encodeURIComponent(d)}`]) {
      const r = links.unwrap(wrap(dest), {from: "www.google.com"});
      assert.ok(r.error, `${dest} -> ${JSON.stringify(r)}`);
    }
  }
  // A good outer layer around a hostile inner one fails as a whole (no partial unwrap that would loop).
  const inner = "https://l.facebook.com/l.php?u=" + encodeURIComponent("javascript:alert(1)");
  assert.ok(links.unwrap("https://www.google.com/url?q=" + encodeURIComponent(inner), {from: "www.facebook.com"}).error);
  // Too deep.
  let deep = "https://example.org/";
  for (let i = 0; i < 6; i++) deep = "https://www.google.com/url?q=" + encodeURIComponent(deep);
  assert.match(links.unwrap(deep, {from: "www.google.com"}).error, /too many/);
  // Not a wrapper, lookalike hosts, malformed input.
  for (const href of ["https://example.org/url?q=https://x.example", "https://www.google.com.evil.example/url?q=https://x.example", "https://evilgoogle.com/url?q=https://x.example",
    "https://www.google.com/search?q=https://x.example", "not a url", "", null, "https://www.bing.com/ck/a?u=a1!!!", "https://www.bing.com/ck/a?u=a1" + Buffer.from("javascript:alert(1)").toString("base64url")]) {
    assert.ok(links.unwrap(href).error, String(href));
  }
  for (const r of [links.unwrap("https://www.google.com/url?q=https%3A%2F%2Fexample.org%2F%23frag", {from: "www.google.com"})]) assert.equal(r.url, "https://example.org/#frag");
});

test("link unwrapping DNR rules: main frame only, redirect to the unwrap page, RE2-safe, and the same patterns as the page", () => {
  const rules = dnr.compileLinks(UNWRAP);
  assert.equal(rules.length, links.WRAPPERS.length + links.SCANNERS.length + links.EMAIL_TRACKERS.length);
  assert.throws(() => dnr.compileLinks("https://example.org/unwrap.html"));
  for (const r of rules) {
    assert.deepEqual(r.condition.resourceTypes, ["main_frame"]);
    assert.equal(r.action.redirect.regexSubstitution, `${UNWRAP}#\\0`);
    assert.ok(abp.re2Compatible(r.condition.regexFilter), r.condition.regexFilter);
    assert.ok(r.condition.regexFilter.length < 400);
  }
  const fires = (url, initiator = "www.google.com") => rules.some((r) => matches(r, {url, initiator, type: "main_frame"}));
  assert.ok(fires("https://www.google.com/url?q=https%3A%2F%2Fexample.org"));
  assert.ok(!fires("https://www.google.com/url?q=javascript%3Aalert(1)"), "a non-http destination is never even redirected");
  assert.ok(!fires("https://www.google.com/search?q=https%3A%2F%2Fexample.org"));
  assert.ok(!rules.some((r) => matches(r, {url: "https://www.google.com/url?q=https%3A%2F%2Fexample.org", initiator: "www.google.com", type: "sub_frame"})));
  // From anywhere but the redirector's own site (a mail client, another site, the address bar): left alone.
  for (const initiator of [null, "mail.example", "outlook.live.com", "evil.example"]) {
    assert.ok(!fires("https://www.google.com/url?q=https%3A%2F%2Fevil.example", initiator), String(initiator));
    assert.ok(!fires("https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example", initiator), String(initiator));
  }
  assert.ok(fires("https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org", "www.facebook.com"));
  assert.ok(fires("https://www.awin1.com/cread.php?ued=https%3A%2F%2Fshop.example", "blog.example"), "open affiliate redirectors from anywhere");
  // Email click trackers: decodable ones open the destination directly; opaque ones stop on the interstitial, from anywhere.
  assert.ok(fires("https://r1.us-east-2.awstrack.me/L0/https:%2F%2Fshop.example%2F/1/010f0193aabbccdd-11223344-5566-7788-99aa-bbccddeeff00-000000/AbC=401", null));
  assert.ok(fires("https://click.e.store.example/?qs=" + "ab12".repeat(40), null));
  assert.ok(fires("https://links.mail.example/ls/click?upn=u001.abc", null));
  assert.ok(!fires("https://shop.example/ls/clicks", null));
  assert.ok(!fires("https://news.substack.com/redirect/2/" + Buffer.from(JSON.stringify({e: "unsubscribe-token"})).toString("base64url") + ".sig", null),
    "Substack tokens that are not web addresses keep working through Substack");
  // Mail security scanners: always to the interstitial (never unwrapped), from anywhere, above the cleaning tier.
  for (const url of ["https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org&data=x", "https://urldefense.proofpoint.com/v2/url?u=https-3A__example.org_a&d=x",
    "https://protect-eu.mimecast.com/s/AbCdEf?domain=example.org", "https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fexample.org"]) {
    const hit = rules.filter((r) => matches(r, {url, type: "main_frame"}));
    assert.equal(hit.length, 1, url);
    assert.equal(hit[0].priority, dnr.PRIORITY.scanner);
    assert.equal(outcome([...rules, ...dnr.compileParams()], {url: url + "&utm_source=x", type: "main_frame"}), "redirect");
  }
  // "Continue through the scanner": one session allow for that tab and that scanner host, above the redirect.
  const pass = dnr.scannerPassRule(200000, "nam02.safelinks.protection.outlook.com", 7);
  const all = [...rules, ...dnr.compileParams(), pass];
  const safe = "https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org&data=x&utm_source=y";
  assert.equal(outcome(all, {url: safe, type: "main_frame", tabId: 7}), "allow", "the scanner gets its own address, untouched");
  assert.equal(outcome(all, {url: safe, type: "main_frame", tabId: 8}), "redirect", "other tabs still see the interstitial");
  assert.ok(pass.priority < dnr.PRIORITY.threat);
  assert.throws(() => dnr.scannerPassRule(1, "evil.example", 7), /scanner/);
});

test("compact email candidates retain strict validation and exact GET-only recovery", () => {
  const short = "https://click.mail.example/?qs=ab12&signature=keep%2Bdata";
  const full = "https://click.mail.example/?qs=" + "a".repeat(80);
  assert.equal(links.emailCandidateOf(short).id, "sfmc");
  assert.equal(links.scannerOf(short), null);
  assert.equal(links.scannerOf(full).id, "sfmc");
  const sparkShort = "https://mail.example/f/a/abc~~/xyz~/abc";
  const sparkFull = "https://mail.example/f/a/" + "a".repeat(22) + "~~/xyz~/" + "b".repeat(40);
  assert.equal(links.emailCandidateOf(sparkShort).id, "sparkpost");
  assert.equal(links.scannerOf(sparkShort), null);
  assert.equal(links.scannerOf(sparkFull).id, "sparkpost");
  const rules = dnr.compileLinks(UNWRAP), pass = dnr.emailCandidatePassRule(200000, "click.mail.example", 7, short);
  const req = {url: short, type: "main_frame", tabId: 7};
  assert.equal(outcome([...rules, pass], req), "allow");
  assert.equal(outcome([...rules, pass], {...req, url: full}), "redirect", "the next real tracker on that host is still intercepted");
  assert.equal(outcome([...rules, pass], {...req, tabId: 8}), "redirect");
  assert.equal(outcome([...rules, pass], {...req, method: "post"}), "none", "neither redirect nor recovery replays POST");
  assert.equal(matches(pass, {...req, url: short + "&changed=1"}), false);
  assert.equal(matches(pass, {...req, url: short.replace("ab12", "AB12")}), false, "original case is preserved");
  assert.equal(pass.condition.regexFilter.includes("\\?"), true);
  assert.deepEqual(pass.condition.requestMethods, ["get"]);
  assert.ok(pass.priority < dnr.PRIORITY.threat && pass.priority < dnr.PRIORITY.userBlock && pass.priority < dnr.PRIORITY.gpc);
  assert.throws(() => dnr.emailCandidatePassRule(1, "click.mail.example", 7, full), /unmatched/);
  assert.throws(() => dnr.emailCandidatePassRule(1, "other.example", 7, short), /unmatched/);
});

test("automatic candidate sanitation stays exact and below deliberate Relaxed permissions", () => {
  const host = "click.mail.example", url = `https://${host}/?qs=ab12&signature=keep%2Bdata`;
  const pair = dnr.emailCandidatePassRules(200000, host, 7, url, {bounce: true, referrer: true});
  const request = {url, type: "main_frame", tabId: 7};
  assert.equal(outcome(pair, request), "allow");
  assert.equal(headerRules(pair, request).length, 2, "both baseline header policies survive the winning allow");
  const cookies = headerRules(pair, request).find(row => row.action.requestHeaders?.some(header => header.header === "cookie"));
  assert.deepEqual(cookies.action.responseHeaders, [{header: "set-cookie", operation: "remove"}]);
  const referrer = headerRules(pair, request).find(row => row.action.responseHeaders.some(header => header.header === "referrer-policy"));
  assert.deepEqual(referrer.condition.responseHeaders, dnr.compilePrivacy().referrer[0].condition.responseHeaders);
  assert.equal(headerRules(pair, {...request, url: url + "&next=1"}).length, 0);
  assert.equal(headerRules(pair, {...request, tabId: 8}).length, 0);
  assert.equal(headerRules(pair, {...request, method: "post"}).length, 0);
  const relaxed = {id: 1, priority: dnr.PRIORITY.relax, action: {type: "allow"}, condition: {requestDomains: [host], resourceTypes: ["main_frame"]}};
  assert.equal(headerRules([...pair, relaxed], request).length, 0);
  for (const priority of [dnr.PRIORITY.threat, dnr.PRIORITY.userBlock]) {
    assert.equal(outcome([...pair, {id: 2, priority, action: {type: "block"}, condition: {requestDomains: [host], resourceTypes: ["main_frame"]}}], request), "block");
  }
  assert.equal(dnr.emailCandidatePassRules(200000, host, 7, url, {bounce: false, referrer: false}).length, 1);
  assert.throws(() => dnr.emailCandidatePassRules(200000, host, 7, url, null), /sanitation/);
});

// ---- link cleaning (query parameters) ----
test("link cleaner: global names everywhere, ambiguous names only on their sites, the rest of the address untouched", () => {
  const params = require("../../browser/core/params.js");
  const c = (u) => params.clean(u).url;
  assert.equal(c("https://news.example/a?utm_source=x&id=7&fbclid=b&gclid=c#top"), "https://news.example/a?id=7#top");
  assert.equal(c("https://news.example/a?q=a+b%20c&utm_medium=&page=2"), "https://news.example/a?q=a+b%20c&page=2", "encoding and order kept, empty values removed");
  assert.equal(c("https://news.example/?fbclid=1&fbclid=2"), "https://news.example/", "repeated names all go; no dangling ?");
  assert.equal(c("https://github.com/o/r/compare?ref=main&utm_campaign=x"), "https://github.com/o/r/compare?ref=main", "a legitimate ref outside the per-site sets survives");
  assert.equal(c("https://www.amazon.com/dp/B000/ref=sr_1_1?tag=aff-20&keywords=kettle&psc=1&th=1"), "https://www.amazon.com/dp/B000?keywords=kettle&th=1");
  assert.equal(c("https://www.youtube.com/watch?v=abc&si=XYZ&t=42"), "https://www.youtube.com/watch?v=abc&t=42", "si is share tracking on YouTube; t (timestamp) stays");
  assert.equal(c("https://x.com/u/status/1?s=20&t=abc"), "https://x.com/u/status/1");
  assert.equal(c("https://shop.example/p?s=20&t=abc&tag=red"), "https://shop.example/p?s=20&t=abc&tag=red", "generic names elsewhere are content");
  assert.equal(c("https://www.google.com/search?q=kettle&ei=abc&ved=0ah&oq=ket&sxsrf=x&start=10"), "https://www.google.com/search?q=kettle&start=10");
  assert.equal(c("https://app.example/cb?code=abc&state=xyz&utm_source=mail"), "https://app.example/cb?code=abc&state=xyz&utm_source=mail", "auth exchanges preserve the complete URL, including potentially signed tracking names");
  assert.equal(c("https://mail.example/landing?mkt_tok=abc&_hsenc=1&_hsmi=2&utm_source=x"), "https://mail.example/landing?mkt_tok=abc&_hsenc=1&_hsmi=2");
  assert.equal(c("https://bücher.example/?gclid=1&a=1"), "https://xn--bcher-kva.example/?a=1");
  assert.equal(c("https://news.example/a?UTM_SOURCE=x"), "https://news.example/a?UTM_SOURCE=x", "names are exact (DNR is case-sensitive here too)");
  assert.equal(c("https://news.example/a?utm%5Fsource=x&b=1"), "https://news.example/a?b=1", "an encoded name is still that name");
  for (const odd of ["javascript:alert(1)?utm_source=x", "mailto:a@b.example?utm_source=x", "not a url", ""]) assert.equal(c(odd), odd);
  assert.deepEqual(params.clean("https://news.example/a?id=1").removed, []);
  // Coverage the owner asked for.
  const g = new Set(params.GLOBAL);
  for (const n of ["utm_source", "mc_cid", "mc_eid", "pk_campaign", "piwik_campaign", "mtm_source", "hsa_cam", "oly_enc_id", "vero_id", "_openstat", "yclid", "ysclid",
    "gclid", "gclsrc", "gbraid", "wbraid", "dclid", "gad_source", "gad_campaignid", "fbclid", "msclkid", "twclid", "ttclid", "li_fat_id", "igshid", "igsh", "epik", "sccid",
    "rdt_cid", "irclickid", "srsltid", "_gl", "s_kwcid", "ef_id"]) assert.ok(g.has(n), n);
  for (const n of ["ref", "source", "src", "tag", "cid", "si", "s", "t", "id", "code", "state", "token", "session", "q", "page"]) assert.ok(!g.has(n), `${n} is not global`);
  for (const k of params.KEPT) for (const scope of params.SCOPED) assert.ok(!params.namesFor(scope.domains[0]).has(k), `${k} kept on ${scope.domains[0]}`);
});

test("link cleaner: unsubscribe and preference links keep their parameters; recipient tokens are never removed", () => {
  const params = require("../../browser/core/params.js");
  const c = (u) => params.clean(u).url;
  for (const url of ["https://www.linkedin.com/comm/psettings/email-unsubscribe?midToken=AQ&midSig=x&eid=1&trk=e&utm_source=newsletter",
    "https://www.nytimes.com/newsletters/unsubscribe?nl=well&user_id=abc&segment_id=9&campaign_id=1&utm_source=x",
    "https://shop.example/email/preferences?ck_subscriber_id=1&utm_campaign=x", "https://news.example/opt-out?ml_subscriber=1&ml_subscriber_hash=h&fbclid=z",
    "https://site.example/manage-subscriptions?elq=abc&elqTrackId=x&gclid=1", "https://site.example/u/UNSUBSCRIBE?mc_eid=1", "https://p.example/email-settings?utm_source=a"]) {
    assert.equal(c(url), url, url);
  }
  // Away from those pages the recipient tokens are still never removed (they authenticate the reader), the rest is.
  assert.equal(c("https://www.linkedin.com/jobs/view/1?midToken=AQ&midSig=x&trk=eml"), "https://www.linkedin.com/jobs/view/1?midToken=AQ&midSig=x");
  assert.equal(c("https://www.nytimes.com/2026/a.html?nl=well&user_id=a&segment_id=9&smid=x"), "https://www.nytimes.com/2026/a.html?nl=well&user_id=a&segment_id=9");
  assert.equal(c("https://shop.example/p?ck_subscriber_id=1&ml_subscriber=2&ml_subscriber_hash=h&elq=e&elqTrackId=t&utm_source=x"), "https://shop.example/p?ck_subscriber_id=1&ml_subscriber=2&ml_subscriber_hash=h&elq=e&elqTrackId=t");
  for (const n of ["ck_subscriber_id", "ml_subscriber", "ml_subscriber_hash", "elq", "elqTrackId", "midToken", "midSig", "nl", "user_id", "segment_id"]) {
    assert.ok(params.KEPT.includes(n), n);
    assert.ok(!params.GLOBAL.includes(n), n);
  }
  assert.ok(!params.SCOPED.find((s) => s.domains.includes("linkedin.com")).params.includes("eid"));
  // Navigation rules: the same pages are allowed, at the redirect's own priority, so nothing is removed on the way.
  const rules = dnr.compileParams();
  assert.equal(outcome(rules, {url: "https://www.linkedin.com/comm/psettings/email-unsubscribe?midToken=AQ&utm_source=x", type: "main_frame"}), "allow");
  assert.equal(outcome(rules, {url: "https://shop.example/email/preferences?ck_subscriber_id=1&utm_campaign=x", type: "main_frame"}), "allow");
  assert.equal(outcome(rules, {url: "https://shop.example/preferential-pricing?utm_campaign=x", type: "main_frame"}), "redirect", "a word merely starting like it is not a preference page");
  assert.equal(outcome(rules, {url: "https://shop.example/article?utm_campaign=x", type: "main_frame"}), "redirect");
});

test("link cleaner: campaign and ad ids are not global; sign-in, payment, cloud and advertiser consoles are never cleaned", () => {
  const params = require("../../browser/core/params.js");
  for (const n of ["campaign_id", "ad_id", "adset_id", "cmpid"]) assert.ok(!params.GLOBAL.includes(n), n);
  assert.ok(params.SCOPED.find((s) => s.domains.includes("bloomberg.com")).params.includes("cmpid"), "still removed where it is tracking");
  const c = (u) => params.clean(u).url;
  assert.equal(c("https://ads.google.com/aw/campaigns?campaign_id=1&ad_id=2&utm_source=x"), "https://ads.google.com/aw/campaigns?campaign_id=1&ad_id=2&utm_source=x");
  assert.equal(c("https://adsmanager.facebook.com/adsmanager/manage/ads?act=1&campaign_id=1&adset_id=2"), "https://adsmanager.facebook.com/adsmanager/manage/ads?act=1&campaign_id=1&adset_id=2");
  assert.equal(c("https://shop.example/p?campaign_id=1&ad_id=2&adset_id=3&cmpid=4"), "https://shop.example/p?campaign_id=1&ad_id=2&adset_id=3&cmpid=4", "ordinary sites keep them");
  for (const url of ["https://accounts.google.com/o/oauth2/auth?source=x&utm_source=y&ei=z", "https://pay.google.com/gp/w/home?utm_source=x&ved=1",
    "https://affiliate-program.amazon.com/home?tag=me-20&ref_=x&linkCode=y", "https://console.aws.amazon.com/console/home?ref=x&utm_source=y",
    "https://sellercentral.amazon.com/home/ref=xx_1?ref_=y", "https://signin.aws.amazon.com/signin?redirect_uri=x&utm_source=y"]) {
    assert.equal(c(url), url, url);
  }
  assert.equal(c("https://www.amazon.com/dp/B000/ref=sr_1_1?tag=aff-20&th=1"), "https://www.amazon.com/dp/B000?th=1", "the consumer site is still cleaned");
  const rules = dnr.compileParams();
  for (const url of ["https://accounts.google.com/o/oauth2/auth?source=x&utm_source=y", "https://affiliate-program.amazon.com/home?tag=me-20&utm_source=y",
    "https://console.aws.amazon.com/home?ref=x&utm_source=y", "https://sellercentral.amazon.com/home/ref=xx_1?x=1"]) {
    assert.equal(outcome(rules, {url, type: "main_frame"}), "none", url);
  }
});

test("compileParams honours KEPT on the navigation path too, whatever the name lists say", () => {
  const rules = dnr.compileParams({global: ["utm_source", "token", "code"], scoped: [{domains: ["a.example"], params: ["ref", "state", "mkt_tok"]}]});
  const named = new Set(rules.flatMap((r) => (r.action.redirect && r.action.redirect.transform ? r.action.redirect.transform.queryTransform.removeParams : [])));
  const triggers = new Set(rules.map((r) => r.condition.urlFilter).filter(Boolean).map((f) => f.slice(1, -1)));
  for (const kept of ["token", "code", "state", "mkt_tok"]) {
    assert.ok(!named.has(kept), `${kept} never removed`);
    assert.ok(!triggers.has(kept), `${kept} never triggers a redirect`);
  }
  assert.ok(named.has("utm_source") && named.has("ref"));
  assert.ok(!named.has("fbclid") && !named.has("gclid"), "only the names it was given");
  // And the page cleaner, on every scoped site.
  const params = require("../../browser/core/params.js");
  for (const scope of params.SCOPED) {
    const url = `https://www.${scope.domains[0]}/p?${params.KEPT.map((k) => `${k}=1`).join("&")}`;
    assert.equal(params.clean(url).url, url, scope.domains[0]);
  }
});

test("parameter preservation cannot release cross-site frames or suppress navigation cookie sanitation", () => {
  const params = dnr.compileParams();
  for (const sitePolicy of [{sites: {"publisher.example": "strict"}}, {defaultMode: "strict"}]) {
    const modes = dnr.compileModes(sitePolicy).rules;
    for (const path of ["/unsubscribe", "/preferences", "/manage-subscriptions", "/notification-settings"]) {
      const req = {url: `https://unlisted-collector.example${path}?visitor=sample&utm_source=mail`, type: "sub_frame", top: "publisher.example", initiator: "unlisted-collector.example"};
      assert.equal(outcome([...modes, ...params], req), "block", path);
      assert.equal(outcome(params, req), "none", "GET frame URLs are no longer transformed by this generic navigation cleaner");
      assert.equal(strips([...modes, ...params], req), true, "no preservation allow can suppress Strict sanitation");
    }
  }
  const privacy = dnr.compilePrivacy();
  const main = {url: "https://t.co/unsubscribe?utm_source=mail&token=keep", type: "main_frame", method: "get"};
  assert.equal(outcome([...params, ...privacy.bounce], main), "allow", "functional tokens are preserved on GET navigation");
  assert.equal(strips([...params, ...privacy.bounce], main), true, "preserving the URL never restores a redirector's cookies");
  for (const method of ["post", "put", "patch", "delete"]) {
    assert.equal(outcome(params, {...main, method}), "none", "no preserve allow on a body-carrying method");
    assert.equal(outcome(params, {...main, method, url: "https://news.example/article?utm_source=mail"}), "none", "no redirect can replay a submission");
    assert.equal(outcome(params, {...main, method, url: "https://www.amazon.com/dp/B000/ref=sr_1_1?tag=referrer"}), "none");
  }
  const filtered = compileText("||collector.example^$subdocument");
  assert.equal(outcome([...filtered, ...params], {...main, url: "https://collector.example/unsubscribe?utm_source=x", type: "sub_frame"}), "block", "preserving tokens cannot suppress a network list frame block");
});

test("split fixed parameter guards retain unsubscribe, auth and signed-flow coverage", () => {
  const params = require("../../browser/core/params.js");
  const rules = dnr.compileParams({global: ["utm_source"], scoped: []});
  const request = (url) => ({url, type: "main_frame", method: "get"});
  const paths = ["unsub", "unsubscribe", "unsubscribed", "optout", "opt-out", "optdown", "opt-down", "preference", "preferences",
    "preferencecenter", "preference-centre", "emailsettings", "email-preferences", "email-prefs", "managesubscriptions",
    "manage-preferences", "manage-email", "subscription", "subscriptions", "subscriptioncenter", "subscription-centre",
    "notification-settings", "communicationpreferences", "auth", "authentication", "authorize", "authorization", "oauth", "oauth2",
    "sso", "login", "log-in", "signin", "sign-in", "callback", "checkout", "payment"];
  for (const word of paths) for (const pathname of [`/${word}`, `/nested/${word.toUpperCase()}.html`]) {
    const url = `https://site.example${pathname}?utm_source=keep`;
    assert.equal(params.preservedUrl(new URL(url)), true, pathname);
    assert.equal(outcome(rules, request(url)), "allow", pathname);
  }
  for (const key of params.SENSITIVE_KEYS) for (const query of [`${key}=secret&utm_source=keep`, `x=1&${key.toUpperCase()}=secret&utm_source=keep`]) {
    const url = `https://site.example/article?${query}`;
    assert.equal(outcome(rules, request(url)), "allow", key);
    assert.equal(params.clean(url).url, url, key);
  }
  for (const url of ["https://user:password@site.example/article?utm_source=keep", "https://site.example/article?%73ig=secret&utm_source=keep"]) {
    assert.equal(outcome(rules, request(url)), "allow", url);
  }
  for (const suffix of ["/authors?utm_source=drop", "/recheckout?utm_source=drop", "/oauth3?utm_source=drop",
    "/unsubmarine?utm_source=drop", "/article?not_token=1&utm_source=drop", "/article?token_more=1&utm_source=drop",
    "/article?next=https://other.example/?sig=inside-value&utm_source=drop"]) {
    assert.equal(outcome(rules, request(`https://site.example${suffix}`)), "redirect", suffix);
  }
  const emitted = rules.filter((rule) => rule.action.type === "allow").map((rule) => rule.condition.regexFilter);
  for (const union of [params.PRESERVE_REGEX, params.AUTH_REGEX, params.SENSITIVE_QUERY_REGEX]) {
    assert.ok(!emitted.includes(union), "known oversized unions are reference predicates, never emitted guards");
  }
});

test("DNR preserves bare and empty query parts while the raw JS cleaner can remove unrelated tags", () => {
  const params = require("../../browser/core/params.js");
  const rules = dnr.compileParams({global: ["utm_source"], scoped: []});
  const request = (url) => ({url, type: "main_frame", method: "get"});
  const cases = [
    ["?flag&utm_source=drop", "?flag"],
    ["?utm_source=drop&flag#part", "?flag#part"],
    ["?a=1&&utm_source=drop", "?a=1&"],
    ["?&utm_source=drop&a=1", "?&a=1"],
    ["?a=1&utm_source=drop&", "?a=1&"],
  ];
  for (const [query, cleaned] of cases) {
    const url = `https://site.example/article${query}`;
    assert.equal(outcome(rules, request(url)), "allow", "Chrome queryTransform would reconstruct bare parts with an equals sign");
    assert.equal(params.clean(url).url, `https://site.example/article${cleaned}`, "JS retains every other raw query part");
    assert.equal(outcome(rules, {...request(url), method: "post"}), "none");
    assert.equal(outcome(rules, {...request(url), type: "sub_frame"}), "none");
  }
  for (const query of ["?a=&utm_source=drop", "?a=x%26y&utm_source=drop", "?a=x%3Dy&utm_source=drop", "?a=1&utm_source=drop#flag"]) {
    assert.equal(outcome(rules, request(`https://site.example/article${query}`)), "redirect", "normal key=value parts remain eligible");
  }
});

test("link cleaner and DNR rules agree: every name the page cleaner removes has a navigation rule on the same sites", () => {
  const params = require("../../browser/core/params.js");
  const rules = dnr.compileParams();
  const fires = (url) => rules.some((r) => matches(r, {url, type: "main_frame"}));
  for (const name of params.GLOBAL) assert.ok(fires(`https://news.example/a?x=1&${encodeURIComponent(name).replace(/%5B/g, "[").replace(/%5D/g, "]")}=1`) || name.includes("["), name);
  for (const scope of params.SCOPED) for (const name of scope.params) {
    assert.ok(fires(`https://www.${scope.domains[0]}/p?${name}=1`), `${name} on ${scope.domains[0]}`);
  }
  assert.ok(!fires("https://github.com/o/r?ref=main"));
  assert.ok(fires("https://www.amazon.com/dp/B000/ref=sr_1_1"));
  const path = rules.find((r) => r.action.redirect && r.action.redirect.regexSubstitution);
  const out = "https://www.amazon.com/dp/B000/ref=sr_1_1?k=v".replace(new RegExp(path.condition.regexFilter), path.action.redirect.regexSubstitution.replace(/\\(\d)/g, "$$$1"));
  assert.equal(out, "https://www.amazon.com/dp/B000?k=v");
});

test("tracking cookies: analytics, ad and click-id cookies are removed; logins, carts, consent and preferences are not", () => {
  const cookies = require("../../browser/core/cookies.js");
  for (const name of ["_ga", "_ga_ABC123XYZ", "_gid", "_gat_UA-1", "_gcl_au", "_gcl_aw", "_gac_UA-1", "_fbp", "_fbc", "_uetsid", "_uetvid", "_uetmsclkid", "_ttp", "_scid",
    "_pin_unauth", "_hjSessionUser_123", "_hjid", "ajs_anonymous_id", "ajs_user_id", "mp_0123abcd_mixpanel", "amplitude_id_abc", "_clck", "_clsk", "li_fat_id",
    "_rdt_uuid", "_pk_id.1.abcd", "hubspotutk", "__hstc", "_epik", "__utma", "_cs_id", "taboola_session_id"]) assert.equal(cookies.classify(name, ".shop.example"), "remove", name);
  // Names that are not unique to one tracker: only on their vendor's own domains.
  for (const [name, vendor] of [["IDE", ".doubleclick.net"], ["test_cookie", ".doubleclick.net"], ["DSID", ".doubleclick.net"], ["uuid2", ".adnxs.com"], ["anj", ".adnxs.com"],
    ["muc_ads", ".x.com"], ["muc_ads", ".twitter.com"], ["t_gid", ".taboola.com"], ["_kuid_", ".krxd.net"], ["_cc_id", ".krxd.net"]]) {
    assert.equal(cookies.classify(name, vendor), "remove", `${name} on ${vendor}`);
    for (const elsewhere of [".vpn.university.example", "intranet.corp.example", "", undefined]) assert.equal(cookies.classify(name, elsewhere), null, `${name} on ${elsewhere}`);
  }
  // Pulse / Ivanti Connect Secure keeps its VPN session in DSID: never removed there.
  assert.equal(cookies.classify("DSID", "vpn.university.example"), null);
  // Opt-out and consent cookies are never removed, whatever vendor pattern they resemble.
  for (const name of ["_hjOptOut", "taboola_optout", "_cs_c", "_cs_optout", "mtm_consent", "mtm_consent_removed", "__hs_opt_out", "_pk_consent.1", "ajs_consent", "_ga_optout"]) {
    assert.equal(cookies.classify(name, ".shop.example"), null, name);
  }
  // Hotjar's poll and survey state is the widget remembering an answer, not an identifier.
  for (const name of ["_hjDonePolls", "_hjMinimizedPolls", "_hjClosedSurveyInvites", "_hjShownFeedbackMessage"]) assert.equal(cookies.classify(name, ".shop.example"), null, name);
  assert.equal(cookies.classify("MUID"), null, "left alone: session-limiting it broke Bing search");
  for (const name of ["sessionid", "session", "csrftoken", "XSRF-TOKEN", "cart", "user_session", "_gh_sess", "OptanonConsent", "euconsent-v2", "CookieConsent", "theme",
    "prefs", "SID", "HSID", "__Secure-3PSID", "_gaz", "ga", "_g", "lang", "_shopify_y", "", null]) assert.equal(cookies.classify(name), null, String(name));
});

test("cookie and bounce rules: third-party tracker hosts and opaque redirectors lose cookies; the per-site brake lifts only navigation cleaning", () => {
  const {cookies, bounce} = dnr.compilePrivacy({trackerDomains: ["metrics.vendor.example"], bounceDomains: ["click.shop.example"]});
  const brake = dnr.compileModes({cleanOff: ["braked.example"]}).rules;
  const filters = compileText("/collect?v=");
  const all = [...cookies, ...bounce, ...brake, ...filters, ...dnr.compileParams(), ...dnr.compileLinks(UNWRAP)];
  const strips = (req) => headerRules(all, req).some((r) => r.action.requestHeaders && r.action.requestHeaders[0].header === "cookie");
  assert.ok(strips({url: "https://www.facebook.com/plugins/like.php", initiator: "news.example", type: "sub_frame"}));
  assert.ok(strips({url: "https://metrics.vendor.example/p.js", initiator: "news.example", type: "script"}));
  assert.ok(!strips({url: "https://www.facebook.com/x", initiator: "www.facebook.com", type: "xmlhttprequest"}), "first party keeps its cookies");
  assert.ok(!strips({url: "https://accounts.google.com/gsi/iframe", initiator: "news.example", type: "sub_frame"}), "sign-in keeps its cookies");
  assert.ok(strips({url: "https://t.co/AbC", type: "main_frame"}), "bounce: t.co");
  assert.ok(strips({url: "https://click.shop.example/aff?id=1", type: "main_frame"}), "bounce: disguised click-through");
  assert.ok(strips({url: "https://www.facebook.com/plugins/like.php", initiator: "braked.example", type: "sub_frame"}), "brake: third-party tracker cookies still stripped (Relaxed lifts that)");
  assert.equal(outcome(all, {url: "https://braked.example/a?utm_source=x", type: "main_frame"}), "allow", "brake: no parameter stripping on navigations to it");
  assert.equal(outcome(all, {url: "https://braked.example/collect?v=1", initiator: "braked.example", type: "ping"}), "block", "brake: URL filters still apply");
  assert.equal(outcome(all, {url: "https://other.example/a?utm_source=x", type: "main_frame"}), "redirect");
  assert.equal(outcome(all, {url: "https://braked.example/fp/tags?org_id=1", initiator: "braked.example", type: "script"}), "none", "brake lifts nothing but cleaning (no hand filter here)");
  const hand = dnr.compileHand("replay");
  assert.equal(outcome([...all, ...hand], {url: "https://braked.example/fp/tags?org_id=1", initiator: "braked.example", type: "script"}), "block", "hand-written filters stay on a braked site");
});

test("bounce list from upstream: subdomains only, never payment, sign-in or console hosts", () => {
  const upstream = ["click.shop.example", "shop.example", "go.checkout.com", "link.afterpay.com", "x.affirm.com", "affirm.com", "pay.google.com", "track.news.example",
    "co.uk", "click.example.co.uk", "accounts.google.com", "BAD_NAME.example", "login.microsoftonline.com", "go.paypal.com"];
  const {bounce} = dnr.compilePrivacy({bounceDomains: upstream});
  const names = bounce.flatMap((r) => r.condition.requestDomains);
  for (const ok of ["click.shop.example", "track.news.example", "click.example.co.uk"]) assert.ok(names.includes(ok), ok);
  for (const bad of ["shop.example", "go.checkout.com", "link.afterpay.com", "x.affirm.com", "affirm.com", "pay.google.com", "co.uk", "accounts.google.com", "BAD_NAME.example",
    "login.microsoftonline.com", "go.paypal.com"]) assert.ok(!names.includes(bad), bad);
  for (const r of bounce) {
    assert.ok(r.condition.excludedRequestDomains.includes("checkout.com") && r.condition.excludedRequestDomains.includes("accounts.google.com"));
    assert.equal(r.priority, dnr.PRIORITY.clean);
  }
  const strip = (url) => headerRules(bounce, {url, type: "main_frame"}).length > 0;
  assert.ok(strip("https://click.shop.example/aff?id=1"));
  assert.ok(!strip("https://go.checkout.com/pay?x=1") && !strip("https://shop.example/"));
});

// ---- privacy signals ----
test("privacy rules: Sec-GPC everywhere above every allow; third-party beacons; Referrer-Policy only tightened", () => {
  const {gpc, referrer, beacons} = dnr.compilePrivacy();
  assert.equal(gpc[0].priority, dnr.PRIORITY.gpc);
  assert.deepEqual(gpc[0].action.requestHeaders, [{header: "sec-gpc", operation: "set", value: "1"}]);
  assert.ok(gpc[0].condition.resourceTypes.includes("main_frame"));
  const exc = dnr.compileUserState([], [{id: "e", site: "a.example", host: "a.example", path: "/x", type: "script", expiresAt: Date.now() + 60000}], Date.now()).rules;
  assert.equal(headerRules([...gpc, ...exc], {url: "https://a.example/x", initiator: "a.example", type: "script"}).filter((r) => r.action.requestHeaders.some((h) => h.header === "sec-gpc")).length, 1, "an exception does not switch GPC off");
  const b = [...beacons];
  assert.equal(outcome(b, {url: "https://collector.example/e", initiator: "news.example", type: "ping"}), "block");
  assert.equal(outcome(b, {url: "https://news.example/e", initiator: "www.news.example", type: "ping"}), "none", "first-party beacons are left to the filters");
  const values = referrer[0].condition.responseHeaders[0].values;
  const re = (v) => new RegExp(`^${v.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i");
  const fires = (header) => values.some((v) => re(v).test(header));
  for (const weak of ["unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin", "no-referrer, unsafe-url"]) assert.ok(fires(weak), weak);
  for (const strong of ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url, no-referrer", "origin"]) assert.ok(!fires(strong), strong);
});

// ---- site modes ----
test("site modes: Strict blocks third-party scripts, frames and fonts except functional providers; strips third-party cookies", () => {
  const {rules, kinds} = dnr.compileModes({sites: {"news.example": "strict"}, allowHosts: {"news.example": ["cdn.newsassets.example"]}});
  const req = (url, type, initiator = "www.news.example") => ({url, initiator, type});
  assert.equal(outcome(rules, req("https://widgets.vendor.example/w.js", "script")), "block");
  assert.equal(outcome(rules, req("https://embed.vendor.example/", "sub_frame")), "block");
  assert.equal(outcome(rules, req("https://fonts.vendor.example/a.woff2", "font")), "block");
  assert.equal(outcome(rules, req("https://img.vendor.example/a.png", "image")), "none", "images are not Strict's business");
  assert.equal(outcome(rules, req("https://static.news.example/app.js", "script")), "none", "first party");
  assert.equal(outcome(rules, req("https://cdn.newsassets.example/app.js", "script")), "none", "a host you allowed");
  for (const ok of ["https://js.stripe.com/v3/", "https://www.paypal.com/sdk/js", "https://challenges.cloudflare.com/turnstile/v0/api.js", "https://cdnjs.cloudflare.com/ajax/libs/x.js", "https://accounts.google.com/gsi/client"]) {
    assert.equal(outcome(rules, req(ok, "script")), "none", ok);
  }
  assert.equal(outcome(rules, req("https://widgets.vendor.example/w.js", "script", "other.example")), "none", "other sites stay Standard");
  const cookie = headerRules(rules, req("https://img.vendor.example/a.png", "image"));
  assert.ok(cookie.some((r) => r.action.requestHeaders && r.action.requestHeaders[0].header === "cookie"));
  assert.ok(!headerRules(rules, req("https://js.stripe.com/v3/", "script")).length, "payment providers keep their cookies");
  for (const id of Object.keys(kinds)) assert.ok(rules.some((r) => String(r.id) === id));
  assert.ok(Object.values(kinds).includes("strict"));
});

test("site modes: No scripts blocks every script of the site and adds script-src 'none'; Strict as default spares sites set otherwise", () => {
  const {rules} = dnr.compileModes({defaultMode: "strict", sites: {"reader.example": "noscript", "app.example": "standard"}});
  assert.equal(outcome(rules, {url: "https://reader.example/app.js", initiator: "reader.example", type: "script"}), "block");
  assert.ok(rules.some((r) => r.action.type === "modifyHeaders" && r.action.responseHeaders && r.action.responseHeaders[0].value === "script-src 'none'" && r.condition.requestDomains.includes("reader.example")));
  assert.equal(outcome(rules, {url: "https://vendor.example/w.js", initiator: "any.example", type: "script"}), "block", "Strict by default");
  assert.equal(outcome(rules, {url: "https://vendor.example/w.js", initiator: "app.example", type: "script"}), "none", "a site set to Standard");
  const paymentScript = {url: "https://m.stripe.network/inner.js", initiator: "js.stripe.com", type: "script"};
  assert.equal(outcome(rules, paymentScript), "block", "unprepared contexts have no implicit functional-provider bypass");
  assert.equal(outcome(dnr.compileModes({defaultMode: "strict"}, {topSites: ["stripe.com"]}).rules, paymentScript), "none", "the existing functional exception returns with the complete prepared policy");
  for (const r of rules) assert.ok([dnr.PRIORITY.mode, dnr.PRIORITY.clean, dnr.PRIORITY.modeHeaders, dnr.PRIORITY.relax].includes(r.priority));
  // The No-scripts policy sits above the cleaning brake: switching cleaning off cannot switch scripts back on.
  const braked = dnr.compileModes({sites: {"reader.example": "noscript"}, cleanOff: ["reader.example"]}).rules;
  assert.ok(headerRules(braked, {url: "https://reader.example/", type: "main_frame"}).some((r) => r.action.responseHeaders && r.action.responseHeaders[0].value === "script-src 'none'"));
  assert.deepEqual(dnr.compileModes({sites: {"co.uk": "noscript", "x.example": "bogus"}}).rules, [], "invalid sites and modes compile to nothing");
  // Allow host under a Strict default applies on that site only.
  const repaired = dnr.compileModes({defaultMode: "strict", allowHosts: {"tomsguide.com": ["vanilla.futurecdn.net"]}}).rules;
  assert.equal(outcome(repaired, {url: "https://vanilla.futurecdn.net/main.js", initiator: "www.tomsguide.com", type: "script"}), "none");
  assert.equal(outcome(repaired, {url: "https://vanilla.futurecdn.net/main.js", initiator: "other.example", type: "script"}), "block");
  assert.equal(outcome(repaired, {url: "https://ads.vendor.example/x.js", initiator: "www.tomsguide.com", type: "script"}), "block");
});

test("click-to-load: a held embed loads for one tab after a click, still without cookies unless the user chose them", () => {
  const {rules} = dnr.compileModes({sites: {"news.example": "strict"}});
  const {cookies} = dnr.compilePrivacy();
  const allow = dnr.embedRule(300000, "youtube", 7);
  const all = [...rules, ...cookies, allow];
  const req = (tabId, url = "https://www.youtube.com/embed/abc") => ({url, initiator: "www.news.example", type: "sub_frame", tabId});
  assert.equal(outcome(all, req(7)), "allow");
  assert.equal(outcome(all, req(8)), "block");
  assert.ok(strips(all, req(7)), "a loaded embed gets no third-party cookies");
  assert.ok(strips([...rules, dnr.embedRule(300000, "disqus", 7)], req(7, "https://disqus.com/embed/comments/")), "Strict's own stripping too");
  const withCookies = dnr.embedRule(300001, "youtube", 7, {withCookies: true});
  assert.ok(!strips([...rules, ...cookies, withCookies], req(7)), "with cookies: lifted for that tab");
  assert.ok(strips([...rules, ...cookies, withCookies], req(8)), "and only that tab");
  assert.ok(allow.priority < dnr.PRIORITY.clean && withCookies.priority > dnr.PRIORITY.clean && withCookies.priority < dnr.PRIORITY.threat);
  assert.throws(() => dnr.embedRule(1, "nope", 1));
});

// ---- surrogates ----
test("surrogates: known tracker scripts redirect to bundled stubs that exist and make no requests", () => {
  const rules = dnr.compileSurrogates();
  const list = dnr.compileList("trackers", ["google-analytics.com", "googletagmanager.com"]).rules;
  const all = [...rules, ...list];
  assert.equal(outcome(all, {url: "https://www.google-analytics.com/analytics.js", initiator: "a.example", type: "script"}), "redirect");
  assert.equal(outcome(all, {url: "https://www.google-analytics.com/g/collect?v=2", initiator: "a.example", type: "ping"}), "block");
  for (const s of dnr.SURROGATES) {
    const code = fs.readFileSync(path.join(root, "browser/surrogates", s.file), "utf8");
    assert.doesNotMatch(code, /fetch|XMLHttpRequest|sendBeacon|WebSocket|Image\(|createElement|document\.cookie|localStorage|https?:/, s.file);
  }
});

test("surrogates run: the APIs pages call exist, callbacks fire, queued commands drain", async () => {
  const vm = require("node:vm");
  const run = (file, window) => { const ctx = vm.createContext({window, setTimeout, queueMicrotask, Array, Object}); window.window = window; vm.runInContext(`with (window) {${fs.readFileSync(path.join(root, "browser/surrogates", file), "utf8")}}`, ctx); return window; };
  const tick = () => new Promise((r) => setTimeout(r, 5));
  let called = 0;
  const w1 = run("google-tag-manager.js", {dataLayer: [{event: "x", eventCallback: () => called++}]});
  w1.dataLayer.push({event: "click", eventCallback: () => called++});
  w1.gtag("event", "purchase", {event_callback: () => called++});
  await tick();
  assert.equal(called, 3);
  const w2 = run("google-analytics.js", {ga: Object.assign(() => {}, {q: [["send", "pageview", {hitCallback: () => called++}]]})});
  w2.ga("send", "event", {hitCallback: () => called++});
  await tick();
  assert.equal(called, 5);
  const w3 = run("google-publisher-tag.js", {googletag: {cmd: [() => called++]}});
  w3.googletag.cmd.push(() => { called++; w3.googletag.defineSlot("/1/x", [300, 250], "div-1").addService(w3.googletag.pubads()).setTargeting("a", "b"); w3.googletag.enableServices(); w3.googletag.display("div-1"); });
  await tick();
  assert.equal(called, 7);
  const w4 = run("segment.js", {analytics: [["track", "x"]]});
  w4.analytics.ready(() => called++);
  w4.analytics.track("y", {}, () => called++);
  await tick();
  assert.equal(called, 9);
  const w5 = run("meta-pixel.js", {});
  w5.fbq("track", "PageView");
  const w6 = run("adobe-launch.js", {});
  w6._satellite.track("x");
  assert.equal(typeof w6.s_gi("x").t, "function");
});

test("categories: every block-capable ruleset has a popup label; header and allow rulesets are quiet", () => {
  for (const id of ["threats", "threats-2", "trackers", "cname", "fp-trackers", "easyprivacy", "easylist", "replay", "ad-recovery", "beacons", "links", "surrogates"]) {
    const cat = dnr.categoryOf(id);
    assert.ok(cat && dnr.CATEGORIES[cat].label, id);
  }
  for (const id of ["params", "embed-params", "gpc", "referrer", "filter-allow"]) assert.equal(dnr.categoryOf(id), null, id);
});
