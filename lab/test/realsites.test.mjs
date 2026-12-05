import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {outcome, servesOn, byHost, realSummary, referenceLists, queryNames, cookieNames, bodyNames, redactPath, refusal, pickInner, sameOwner, blockedHere, loadCause, SAMPLE} from "../lib/realsites.mjs";
import {prove} from "../lib/differential.mjs";
import {readLayers} from "../lib/layers.mjs";
import {realSection, realLead} from "../lib/report.mjs";

test("the sample is dated, about two hundred sites, each a home page with a category", () => {
  const sample = JSON.parse(fs.readFileSync(SAMPLE, "utf8"));
  assert.match(sample.date, /^\d{4}-\d{2}-\d{2}$/);
  assert.ok(sample.sites.length >= 180 && sample.sites.length <= 220);
  assert.ok(new Set(sample.sites.map((s) => s.category)).size >= 14);
  assert.equal(new Set(sample.sites.map((s) => s.url)).size, sample.sites.length);
  for (const s of sample.sites) { assert.match(s.url, /^https:\/\/[^/]+\/$/); assert.ok(s.category); }
});

test("a DNS or proxy refusal is the network filter's, never the extension's", () => {
  assert.equal(outcome({responded: true, error: "net::ERR_ABORTED"}), "reached", "a response came back first");
  assert.equal(outcome({error: "net::ERR_BLOCKED_BY_CLIENT"}), "extension");
  for (const e of ["net::ERR_NAME_NOT_RESOLVED", "net::ERR_TUNNEL_CONNECTION_FAILED", "net::ERR_PROXY_CONNECTION_FAILED", "net::ERR_CONNECTION_REFUSED"]) assert.equal(outcome({error: e}), "network", e);
  assert.equal(outcome({error: "net::ERR_ABORTED"}), "cancelled");
  assert.equal(outcome({error: "net::ERR_HTTP2_PROTOCOL_ERROR"}), "failed");
  assert.equal(outcome({}), "pending");
});

test("requests group by host, with third parties by registrable domain and identifiers from the address or a cookie", () => {
  const hosts = byHost([
    {url: "https://www.news.example/", type: "Document", responded: true},
    {url: "https://static.news.example/app.js", type: "Script", responded: true},
    {url: "https://px.tracker.example/p?uid=a8Fj29dkLq0Zx", type: "Image", responded: true},
    {url: "https://px.tracker.example/p?v=3", type: "Image", cookie: true, error: "net::ERR_BLOCKED_BY_CLIENT"},
    {url: "https://px.tracker.example/p?v=4", type: "Ping", error: "net::ERR_NAME_NOT_RESOLVED"},
    {url: "data:image/gif;base64,R0lGOD", type: "Image", responded: true},
  ], "news.example");
  assert.deepEqual(Object.keys(hosts).sort(), ["px.tracker.example", "static.news.example", "www.news.example"]);
  assert.equal(hosts["static.news.example"].third, false);
  assert.deepEqual(hosts["px.tracker.example"], {party: "tracker.example", third: true, attempted: 3, reached: 1, extension: 1, network: 1, cancelled: 0, failed: 0, pending: 0,
    late: 0, id: 2, idReached: 1, idExtension: 1, idNetwork: 0, idLate: 0, idNames: {"query uid": 1}, idRequests: {"Image /p [query uid]": 1}, types: {Image: 2, Ping: 1}});
});

test("the domain a site sends the visitor on to is its own", () => {
  const hosts = byHost([{url: "https://www.moved.example/", type: "Document", responded: true},
    {url: "https://api.moved.example/v?uid=a8Fj29dkLq0Zx", type: "XHR", responded: true},
    {url: "https://px.tracker.example/p?uid=a8Fj29dkLq0Zx", type: "Image", responded: true}], ["old.example", "moved.example"]);
  assert.deepEqual([hosts["api.moved.example"].third, hosts["px.tracker.example"].third], [false, true]);
});

test("an inner link that leaves for another business is not the site's page", () => {
  assert.ok(sameOwner("the-independent.com", ["independent.co.uk"]));
  assert.ok(sameOwner("news.example", ["news.example"]));
  assert.ok(!sameOwner("helixsleep.com", ["sleepfoundation.org"]));
  assert.ok(!sameOwner("apnews.com", ["texastribune.org"]));
  assert.ok(!sameOwner("ap.org", ["map.org"]), "short names are too common to compare");
});

test("an identifier either the learned detector or the hand rules see is counted", () => {
  assert.deepEqual(queryNames("https://t.example/p?uid=a8Fj29dkLq0Zx"), ["uid"], "short random ids the model passes over");
  assert.deepEqual(queryNames("https://t.example/p?_ga=GA1.2.1234567890.1700000000"), ["_ga"], "an analytics id the rules pass over");
});

test("a request whose only identifiers are a bot vendor's cookies is the bot check", () => {
  assert.equal(servesOn({}, "https://a.example/", ["Script /cdn-cgi/x.js [cookie __cf_bm]", "XHR /y [cookie _cfuvid, cookie datadome]"]), "bot or fraud check");
  assert.equal(servesOn({}, "https://a.example/", ["XHR /y [cookie __cf_bm, cookie visitor_id]"]), null);
  assert.equal(servesOn({verdict: "leave", serves: "signed media", paths: ["^/v/"]}, "https://a.example/", ["Media /v/x [query sig]", "Image /favicon.ico [cookie __cf_bm]"]), "signed media");
  assert.equal(servesOn({verdict: "leave", serves: "signed media", paths: ["^/v/"]}, "https://a.example/", ["Media /w/x [query sig]"]), null);
  const stream = {verdict: "leave", serves: "video stream", paths: ["^/live/"], names: ["query traceid", "query CMCD"]};
  assert.equal(servesOn(stream, "https://station.example/", ["XHR /live/*/index.m3u8 [query traceid, query CMCD]"]), "video stream");
  assert.equal(servesOn(stream, "https://station.example/", ["XHR /live/*/index.m3u8 [query traceid, query device_id]"]), null, "another identifier on the same path is tracking");
  const two = {verdict: "leave", serves: "sign-in", paths: ["^/account/"], also: [{serves: "signed media", paths: ["^/v/"]}]};
  assert.equal(servesOn(two, "https://a.example/", ["XHR /account/x [body deviceId]", "Image /v/y [query sig]"]), "sign-in, signed media");
  assert.equal(servesOn(two, "https://a.example/", ["XHR /account/x [body deviceId]", "Ping /collect [query uid]"]), null);
});

test("a request the extension blocked only after sending it counts as received", () => {
  const url = "https://late.example/p?uid=a8Fj29dkLq0Zx", error = "net::ERR_BLOCKED_BY_CLIENT";
  assert.equal(outcome({url, error, sent: true}), "reached");
  assert.equal(outcome({url, error}), "extension", "never sent");
  assert.equal(outcome({url, error: "net::ERR_NAME_NOT_RESOLVED", sent: true}), "network");
  const h = byHost([{url, type: "Script", error, sent: true}, {url, type: "Script", error}], "page.example")["late.example"];
  assert.deepEqual([h.attempted, h.reached, h.extension, h.idReached, h.idExtension, h.idLate], [2, 1, 1, 1, 1, 1]);
});

test("what made a request identifying is kept by name, never by value", () => {
  assert.deepEqual(queryNames("https://px.tracker.example/p?uid=a8Fj29dkLq0Zx&v=3&page=home"), ["uid"]);
  assert.deepEqual(cookieNames("sid=a8Fj29dkLq0Zx9; theme=dark"), ["sid"]);
  const hosts = byHost([{url: "https://sync.other.example/s", type: "XHR", cookie: ["sid"], responded: true},
    {url: "https://sync.other.example/s?uid=a8Fj29dkLq0Zx", type: "XHR", cookie: ["sid"], responded: true}], "news.example");
  assert.deepEqual(hosts["sync.other.example"].idNames, {"cookie sid": 2, "query uid": 1});
  assert.doesNotMatch(JSON.stringify(hosts), /a8Fj29dkLq0Zx/);
});

test("an identifier request is kept as its type, a path with the variable segments starred, and names only", () => {
  assert.equal(redactPath("https://c.paywall.example/xbuilder/experience/execute?aid=a8Fj29dkLq0Zx"), "/xbuilder/experience/execute");
  assert.equal(redactPath("https://t.example/v2/12345678/a8Fj29dkLq0Zx/main.8f2c91ab.js"), "/v2/*/*/main.8f2c91ab.js");
  const hosts = byHost([{url: "https://c.paywall.example/api/v3/a8Fj29dkLq0Zx?aid=Zq9kLm31PpQr7", type: "XHR", cookie: ["xbc"], responded: true},
    {url: "https://c.paywall.example/api/v3/Qw8rTy21UiOp9?aid=Zq9kLm31PpQr7", type: "XHR", cookie: ["xbc"], responded: true}], "news.example");
  assert.deepEqual(hosts["c.paywall.example"].idRequests, {"XHR /api/v3/* [query aid, cookie xbc]": 2});
  assert.doesNotMatch(JSON.stringify(hosts), /a8Fj29dkLq0Zx|Zq9kLm31PpQr7/);
});

const host = (party, over = {}) => ({party, third: true, attempted: 1, reached: 1, extension: 0, network: 0, cancelled: 0, failed: 0, pending: 0, id: 0, idReached: 0, idExtension: 0, types: {}, ...over});
const record = {started: "2026-12-04T10:00:00.000Z", settleMs: 6000, sample: {date: "2026-12-04"}, reference: {ads: ["ads.listed.example"], malware: [], lists: {ads: {file: "a.txt", date: "2026-12-03"}}},
  sites: [
    {url: "https://a.example/", category: "news", configs: {
      chrome: {hosts: {"ads.listed.example": host("listed.example", {idReached: 1, id: 1}), "sync.new.example": host("new.example", {id: 1, idReached: 1}), "cdn.a.example": host("a.example", {third: false})}},
      standard: {hosts: {"ads.listed.example": host("listed.example", {reached: 0, extension: 1}), "sync.new.example": host("new.example", {id: 1, idReached: 1}),
        "loop.listed.example": host("listed.example", {attempted: 900, reached: 0, extension: 900})}}}},
    {url: "https://b.example/", category: "shopping", configs: {
      chrome: {hosts: {"sync.new.example": host("new.example", {id: 2, idReached: 2})}},
      standard: {hosts: {"sync.new.example": host("new.example", {id: 2, idReached: 2}), "ads.listed.example": host("listed.example")}}}},
    {url: "https://c.example/", category: "news", configs: {chrome: {refused: "HTTP 403", hosts: {}}, standard: {refused: "HTTP 403", hosts: {}}}},
  ]};

test("the summary counts hosts, leaves out refused sites, and ranks unlisted parties that still receive identifiers", () => {
  const r = realSummary(record);
  assert.equal(r.sites, 2);
  assert.deepEqual(r.refused, [{url: "https://c.example/", category: "news", why: "chrome: HTTP 403; standard: HTTP 403"}]);
  assert.deepEqual(r.totals.chrome, {attempted: 3, extension: 0, network: 0, reached: 3, late: 0, id: 4, idExtension: 0, idNetwork: 0, idReached: 4, idLate: 0,
    provenTrackers: 0, provenFunctional: 0, unjudged: 0, hosts: 3, hostsReached: 3, extHosts: 0, netHosts: 0, idHosts: 3, idParties: 2, idTrackers: 2, idFunctional: 0, listedHosts: 1, listedExt: 0, listedNet: 0, listedReached: 1, malwareHosts: 0, malwareReached: 0});
  assert.equal(r.totals.standard.attempted, 904, "attempts include a retry loop the extension stopped");
  assert.equal(r.totals.standard.extension, 901);
  assert.equal(r.totals.standard.hosts, 5);
  assert.equal(r.totals.standard.extHosts, 2);
  assert.equal(r.totals.standard.idHosts, 2);
  assert.equal(r.totals.standard.listedReached, 1, "ads.listed.example got through on b.example");
  assert.equal(r.totals.standard.listedExt, 1, "and was blocked by the extension on a.example");
  assert.deepEqual(r.unlisted, [{party: "new.example", sites: 2, idReached: 3, reference: false, names: []}]);
  assert.deepEqual(r.listedReached, [{host: "ads.listed.example", sites: 1}]);
  assert.deepEqual(r.loops, [{url: "https://a.example/", config: "standard", host: "loop.listed.example", attempts: 900, blockedBy: "companion"}]);
  assert.deepEqual(r.rows.map((x) => x.url), ["https://b.example/", "https://a.example/"], "most identifier requests first");
  assert.equal(r.totals.standard.idParties, 1, "new.example counts once across both sites");
  assert.deepEqual(r.rows.map((x) => x.standard.idParties), [1, 1]);
  assert.deepEqual(r.receivers.map((p) => [p.party, p.sites.length, p.idReached, p.verdict]), [["new.example", 2, 3, null]]);
  assert.equal(realSummary(record, {reviews: {"new.example": {verdict: "block", reason: "ad sync"}}}).receivers[0].reason, "ad sync");
});

test("parties the learner never learns are not offered as candidates, and candidates name their identifiers", () => {
  const site = (url, hosts) => ({url, category: "news", configs: {chrome: {hosts: {}}, standard: {hosts}}});
  const r = realSummary({started: "2026-12-04T10:00:00.000Z", sample: {date: "2026-12-04"}, sites: [
    site("https://a.example/", {"www.recaptcha.net": host("recaptcha.net", {id: 1, idReached: 1}), "c.paywall.example": host("paywall.example", {id: 2, idReached: 2, idNames: {"cookie pid": 2}})}),
    site("https://b.example/", {"www.recaptcha.net": host("recaptcha.net", {id: 1, idReached: 1}), "c.paywall.example": host("paywall.example", {id: 1, idReached: 1, idNames: {"query aid": 1}})})]});
  assert.deepEqual(r.unlisted, [{party: "paywall.example", sites: 2, idReached: 3, reference: false, names: ["cookie pid", "query aid"]}]);
});

test("the reference lists cover a listed domain's subdomains, and record each list's date", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lab-ref-"));
  fs.mkdirSync(path.join(dir, "blocklists"));
  fs.writeFileSync(path.join(dir, "blocklists", "hagezi-pro.plus.txt"), "doubleclick.net\nexample-ads.com\n");
  const ref = referenceLists(["ad.doubleclick.net", "doubleclick.net.evil.example", "cdn.site.example"], dir);
  assert.deepEqual(ref.ads, ["ad.doubleclick.net"]);
  assert.equal(ref.malware, null, "a missing list is reported missing, not empty");
  assert.match(ref.lists.ads.date, /^\d{4}-\d{2}-\d{2}$/);
  fs.rmSync(dir, {recursive: true, force: true});
});

test("real sites lead the report: totals for requests, identifiers and listed hosts, with the review beside each party", () => {
  const lead = realLead(record);
  assert.match(lead.title, /^On 2 real sites, Standard lets 1 tracker receive an identifier; plain Chrome, 2$/);
  for (const label of ["trackers that received an identifier", "functional services that received one", "third-party requests that reached a server", "listed ad and tracker hosts reached"]) assert.match(lead.figures, new RegExp(label));
  assert.equal(realLead(null), null);
  const reviews = {"new.example": {verdict: "leave", serves: "sign-in", reason: "the account box"}};
  assert.match(realLead(record, reviews).title, /Standard lets 0 trackers receive an identifier; plain Chrome, 1$/);
  assert.match(realSection(record, reviews), /<b>sign-in<\/b> the account box/);
  assert.match(realSection(record, {"new.example": {verdict: "block", reason: "ad sync"}}), /blocked from now<\/b> ad sync/);
  assert.match(realSection(record, {"new.example": {verdict: "cannot", reason: "inside the menu script"}}), /cannot be stopped without breaking a page<\/h3>/i);
});

test("the report's real-sites section shows the record, and says how to make one when there is none", () => {
  const html = realSection(record);
  assert.match(html, /new\.example/);
  assert.match(html, /c\.example \(chrome: HTTP 403; standard: HTTP 403\)/);
  assert.match(html, /a\.example asked for loop\.listed\.example 900 times in Standard \(each stopped by the extension\)/);
  assert.match(html, /Each of 3 home pages/);
  assert.match(realSection({...record, sample: {date: "2026-12-04", sites: 60}, stopped: "free disk space fell to 2.4 GB"}), /The first 3 of 60 home pages .* \(the run stopped there: free disk space fell to 2\.4 GB\); 2 loaded in both/);
  assert.match(realSection(null), /node lab\/run\.mjs --real-sites/);
});

test("a page that never arrived is refused, not counted as a page with no third parties", () => {
  assert.equal(refusal({status: null, responded: false, error: "net::ERR_TIMED_OUT"}, "www.shop.example"), "the page did not load (net::ERR_TIMED_OUT)");
  assert.equal(refusal({status: null, responded: false, error: "net::ERR_BLOCKED_BY_CLIENT"}, ""), "the page did not load (net::ERR_BLOCKED_BY_CLIENT)");
  assert.equal(refusal(undefined, ""), "the page did not load");
  assert.equal(refusal({status: null, responded: false, error: null}, ""), "the page did not load (no answer in time)", "a navigation still waiting");
  assert.equal(refusal({status: 403, responded: true, error: null}, "Shop"), "HTTP 403");
  assert.equal(refusal({status: 200, responded: true, error: null}, "Just a moment..."), "a bot challenge");
  // A page that answered and later lost a connection still loaded.
  assert.equal(refusal({status: 200, responded: true, error: "net::ERR_ABORTED"}, "Shop"), null);
});

test("identifiers in request bodies are found by key path, never kept by value", () => {
  const id = "a8Fj29dkLq0ZxQ7mT4vB";
  assert.deepEqual(bodyNames(JSON.stringify({c: {sid: id, sgs: [{id}]}, tp: {url: "https://shop.example/", ok: "true"}})), ["c.sid", "c.sgs[].id"]);
  assert.deepEqual(bodyNames(`payload=${encodeURIComponent(JSON.stringify({visitor: id}))}&lang=en-US`), ["payload.visitor"]);
  assert.deepEqual(bodyNames(`{"type":"session"}\n{"did":"${id}"}`), ["did"]);
  assert.deepEqual(bodyNames(JSON.stringify({[id]: id})), ["*"], "a key that is itself an identifier is starred");
  assert.deepEqual(bodyNames(JSON.stringify({version: id, width: 1440})), [], "names that carry versions are skipped, as in a query");
  assert.deepEqual(bodyNames("\u001f\u008b binary"), []);
  assert.deepEqual(bodyNames(null), []);
  const hosts = byHost([{url: "https://px.tracker.example/c", type: "Fetch", body: JSON.stringify({sid: id}), responded: true}], "shop.example");
  assert.equal(hosts["px.tracker.example"].idReached, 1);
  assert.deepEqual(Object.keys(hosts["px.tracker.example"].idNames), ["body sid"]);
  assert.ok(!JSON.stringify(hosts).includes(id));
});

test("a party is a tracker unless its review names a function, on the sites and request paths that function covers", () => {
  const sample = (path) => ({[`XHR ${path} [query uid]`]: 1});
  const site = (url, paths) => ({url, category: "news", configs: {chrome: {hosts: {}}, standard: {hosts: {"www.search.example": host("search.example", {id: 1, idReached: 1, idRequests: Object.assign({}, ...paths.map(sample))})}}}});
  const rec = {started: "2026-12-04T10:00:00.000Z", sample: {date: "2026-12-04"}, sites: [site("https://www.a.example/", ["/recaptcha/anchor"]), site("https://b.example/", ["/recaptcha/anchor"])]};
  const review = {verdict: "leave", serves: "bot or fraud check", reason: "captcha"};
  assert.equal(realSummary(rec, {reviews: {"search.example": review}}).totals.standard.idTrackers, 0);
  assert.equal(realSummary(rec, {reviews: {"search.example": review}}).totals.standard.idFunctional, 1);
  assert.equal(realSummary(rec, {reviews: {"search.example": {verdict: "leave", reason: "no function named"}}}).totals.standard.idTrackers, 1);
  assert.equal(realSummary(rec, {reviews: {"search.example": {...review, on: ["a.example"]}}}).totals.standard.idTrackers, 1, "b.example is not covered");
  const paths = {"search.example": {...review, paths: ["^/recaptcha/"]}};
  assert.equal(realSummary(rec, {reviews: paths}).totals.standard.idTrackers, 0);
  rec.sites[1] = site("https://b.example/", ["/recaptcha/anchor", "/pagead/id"]);
  const r = realSummary(rec, {reviews: paths});
  assert.equal(r.totals.standard.idTrackers, 1, "its other requests are tracking");
  assert.deepEqual(r.receivers.map((p) => [p.party, p.tracker, p.trackerSites]), [["search.example", true, ["https://b.example/"]]]);
});

test("an identifier the extension let go is counted even when only this Mac's filter stopped it", () => {
  const rec = {started: "2026-12-04T10:00:00.000Z", sample: {date: "2026-12-04"}, sites: [{url: "https://a.example/", category: "news", configs: {chrome: {hosts: {}},
    standard: {hosts: byHost([{url: "https://px.hidden.example/p?uid=a8Fj29dkLq0Zx", type: "Image", error: "net::ERR_TUNNEL_CONNECTION_FAILED", stage: "revisit"},
      {url: "https://px.blocked.example/p?uid=a8Fj29dkLq0Zx", type: "Image", error: "net::ERR_BLOCKED_BY_CLIENT"}], "a.example")}}}]};
  const r = realSummary(rec);
  assert.deepEqual(r.receivers.map((p) => [p.party, p.idReached, p.idSent]), [["hidden.example", 0, 1]]);
  assert.deepEqual(rec.sites[0].configs.standard.hosts["px.hidden.example"].idStages, {revisit: 1});
});

test("values every visitor sends alike are not identifiers, but an id under the same name is", () => {
  const same = [
    "https://fonts.googleapis.com/css2?family=YouTube%20Sans%3Awght%40400%3B500%3B700",
    "https://fonts.googleapis.com/css?family=Google+Sans+Flex:opsz,wght@8..144,400..700|Roboto+Mono:400",
    "https://player.h-cdn.example/svc/cdn/pub/css/widget.css?md5=5d41402abc4b2a76b9719d911017c592",
    "https://app.pace.example/request/page/json/params/?title=Weapons%20(2025)%20%7C%20Rotten%20Tomatoes",
    "https://www.sister.example/ajax/quote/1?callback=jQuery360023456789_1796400000000",
    "https://stores.shop.example/lookup?callback=processStoreData",
    "https://dam.shop.example/a.jpg?im=Resize%3D(1000,1000)",
    "https://img.pub.example/a.jpg?crop=0.668xw%3A1.00xh%3B0.167xw%2C0&resize=980%3A*",
    "https://assets.paper.example/polyfill.min.js?features=es6,es2019,default-3.6,HTMLPictureElement,IntersectionObserver,performance.now",
    "https://player.video.example/svc/css/widget.css?md5=14051-2ca47f0e",
    "https://www.sister.example/ajax/quote/SP500?callback=getDataSP500IiiCOMPIiiDJI",
    "https://player.video.example/script/video/1.js?onReady=onPlayerReady_2",
    "https://dam.shop.example/a.jpg?im=Crop%2Crect%3D(933.62%2C2163.99%2C5517.55%2C3102.52)%3BResize%3D(400%2C225)",
    "https://api.paper.example/ctx/v1/tags?x-api-key=Qm7Tz2LkV9pRx4Wc8Nb1Hd6Yf3Gs5JaE",
    "https://api.paper.example/q?callback=Shop7.JSONP.c4Xy2",
  ];
  for (const url of same) assert.deepEqual(queryNames(url), [], url);
  const ids = {
    "https://t.example/p?family=a8Fj29dkLq0Zx": ["family"],
    "https://t.example/collect?md5=5d41402abc4b2a76b9719d911017c592": ["md5"],
    "https://t.example/p?title=a8Fj29dkLq0Zx": ["title"],
    "https://t.example/p?callback=a8Fj29dkLq0Zx": ["callback"],
    "https://t.example/p.gif?im=a8Fj29dkLq0Zx": ["im"],
    "https://t.example/p?features=a8Fj29dkLq0Zx": ["features"],
    "https://t.example/p?uid=Weapons%202025%20a8Fj29dkLq0Zx": ["uid"],
  };
  for (const [url, names] of Object.entries(ids)) assert.deepEqual(queryNames(url), names, url);
  for (const url of ["https://fonts.example/l/font?kit=6xK3dSBYKcSVTLCoeQqfX1RYOo3aOrxokfXZNXJcftyFko9c&skey=1e026b1c27170b9b",
    "https://use.kit.example/af/1281a1/00000000000000007735a1b2/30/l?primer=7cdcb44be4a7db8877ffa5c0007b8dd865b3bbc383831fe2ea177f62257a9191"]) assert.deepEqual(queryNames(url, "Font"), [], url);
  assert.deepEqual(queryNames("https://cdn.video.example/v2/playlists/a8Fj?search=2026%20Women%20Health%20Survey%20Findings&page_description=This%20survey%20explores%20balance"), []);
  assert.deepEqual(queryNames("https://q.search.example/1/indexes/places/query?x-algolia-agent=Algolia%20for%20JavaScript%20(4.24.0)%3B%20Browser"), []);
  assert.deepEqual(bodyNames(JSON.stringify({filters: "searchCollections:596", hitsPerPage: 100}), {path: "/1/indexes/places/query"}), []);
  assert.deepEqual(bodyNames("methods=%5B%5D&app_key=Qm7Tz2LkV9pRx4Wc8Nb1Hd6Yf3Gs5JaE&is_mobile=false"), []);
  assert.deepEqual(bodyNames(JSON.stringify({data: {"conversation/new-messages": [{conversation_id: "sp_Ab12Cd34_6af70dc97739ed8d77f5ad81"}]}})), []);
  assert.deepEqual(bodyNames(JSON.stringify({name: "projects/shop-prod/locations/prod/salesAgentConfigs/WwJ6G3OIFWwhqe3s"})), []);
  assert.deepEqual(bodyNames(JSON.stringify({name: "projects/shop-prod/locations/prod/users/WwJ6G3OIFWwhqe3s", conversation_id: "a8Fj29dkLq0Zx"})), ["name", "conversation_id"]);
  assert.deepEqual(queryNames("https://api.comments.example/v4/livecomments/site/contentcontainer/id?container_id=a8Fj29dkLq0Zx"), []);
  assert.deepEqual(queryNames("https://c.example/api/3.0/threads/set.json?thread%3Aident=a8Fj29dkLq0Zx"), []);
  assert.deepEqual(queryNames("https://www.apis.example/youtube/v3/videos?id=dQw4w9WgXcQ%2Ca8Fj29dkLq0Zx"), []);
  assert.deepEqual(queryNames("https://img.example/p.jpg?ixlib=react-9.8.1"), []);
  assert.deepEqual(queryNames("https://t.example/collect?container_id=a8Fj29dkLq0Zx&id=a8Fj29dkLq0Zx&ixlib=a8Fj29dkLq0Zx"), ["container_id", "id", "ixlib"]);
  assert.deepEqual(queryNames("https://v.example/embed/x?wmode=opaque%3Fenablejsapi%3D1%26rel%3D0"), []);
  assert.deepEqual(queryNames("https://cdn.video.example/v2/sites/a8Fj/placements/hmicJcvf/embed.js?divId=botr_VmnBN7sf_hmicJcvf_div"), []);
  assert.deepEqual(queryNames("https://playlist.megaphone.fm/?p=FOXM5344109408&episodes=1"), []);
  assert.deepEqual(bodyNames(JSON.stringify({conversation_ids: ["sp_AbC12345_post-9Qm7Tz2"], metadata: {keywords: "Health Policy, Women 2026 Survey"}})), []);
  assert.deepEqual(queryNames("https://player.example/config?sfid=0010J00002BLrTtQAL"), []);
  assert.deepEqual(queryNames("https://w.apps.example/js/eggbox/1/script_f56d77f513b1c0d63489594aad566c97.js?v=1&sign=f56d77f513b1c0d63489594aad566c97"), []);
  assert.deepEqual(queryNames("https://w.apps.example/js/a.js?sign=f56d77f513b1c0d63489594aad566c97"), ["sign"]);
  assert.deepEqual(queryNames("https://reviews.example/data/reviews.json?filter=productid%3Aeq%3A4000282374&filter_reviews=contentlocale%3Aeq%3Aen_CA%2Cfr_CA%2Cen_US&filteredstats=Reviews%2C+questions%2C+answers&sort=relevancy%3Aa1&contentlocale=en_CA%2Cfr_CA%2Cen_US"), []);
  assert.deepEqual(queryNames("https://reviews.example/data/reviews.json?filter=HasMedia%3Aeq%3Atrue&filter=isratingsonly%3Aeq%3Afalse"), []);
  assert.deepEqual(queryNames("https://ab.example/v3/experiment_variants?user_id=00000000-0000-4000-8000-000000000000"), []);
  assert.deepEqual(queryNames("https://ab.example/v3/experiment_variants?experiment_names=hp_video_lifestyle%3Bhp_client_crash_monitor%3BRT-15"), []);
  assert.deepEqual(queryNames("https://clips.example/api/v1/stream?program=EP062700993567"), []);
  assert.deepEqual(queryNames("https://cds.connatix.com/p/1/connatix.player.js?cid=b582666c-87a2-4193-8dad-2c835c276570"), []);
  assert.deepEqual(queryNames("https://t.example/p.js?cid=b582666c-87a2-4193-8dad-2c835c276570"), ["cid"], "only on that player's own host");
  assert.deepEqual(queryNames("https://capi.connatix.com/core/pls?abid=m-jwx61-mng-pen-s2s-fp2"), []);
  assert.deepEqual(queryNames("https://capi.connatix.com/core/pls?abid=a8Fj29dkLq0Zx"), ["abid"]);
  assert.deepEqual(queryNames("https://d1.stream.example/hls/master.m3u8?ads._fw_site_page=https%253A%252F%252Fwww.station.example%252FNews9a&ads.flag=%252Bsltp%252Bemcr%252Bslcb%252Bsbid-fbad%252Baeti%252Bslif-"), [], "encoded twice");
  assert.deepEqual(bodyNames(JSON.stringify({data: {"conversation/realtime-notifications": [{conversation_id: "sp_AbC12345_no$post9"}]}})), []);
  assert.deepEqual(queryNames("https://ab.example/v3/experiment_variants?user_id=00000000-0000-4000-8000-00000000000a"), ["user_id"]);
  assert.deepEqual(queryNames("https://reviews.example/data/reviews.json?filter=authorid%3Aeq%3Aa8Fj29dkLq0Zx&sort=a8Fj29dkLq0Zx"), ["filter", "sort"], "a filter on a person is still counted");
  assert.deepEqual(queryNames("https://audio.example/embeds/artl_x?ui_title_intro=Listen%20Now:&ste=aHR0cHM6Ly93d3cuZXhhbXBsZS5jb20vYXJ0aWNsZQ&pu=https://www.news.example/bayarea/article9Q&cp=%7B%22page_type2%22:%22article%22,%22PageUrl%22:%22https://www.news.example/a9Q%22%7D"), []);
  assert.deepEqual(queryNames("https://d1.stream.example/hls/master.m3u8?ads._fw_h_user_agent=Mozilla%252F5.0%2520(Macintosh)&ads._fw_nielsen_app_id=PE075FB87-C9AE-41D5-8B17-95C0E9301C8E&ads.prof=169843%3Anbcu_ots_web_linear&ads.flag=%2Bsltp%2Bemcr%2Bslcb%2Bsbid&ads.vip=203.0.113.77&ads._fw_site_page=https%3A%2F%2Fwww.station.example%2FNews9a"), []);
  assert.deepEqual(queryNames("https://capture.tour.example/_next/static/x/_buildManifest.js?dpl=dpl_8sHq2LkV9pRx4Wc8Nb1Hd6"), []);
  assert.deepEqual(queryNames("https://www.shop.example/_/App/data/batchexecute?bl=boq_shopping-uiserver_20261130.07_p0"), []);
  assert.deepEqual(queryNames("https://x.stream.example/playlist.m3u8?ads.url=https://www.station.example/sponsored/Local-Steals9a"), []);
  assert.deepEqual(queryNames("https://www.video.example/embed/videoseries?list=PLx9Qm7Tz2LkV9pRx4Wc8Nb1Hd6"), []);
  assert.deepEqual(queryNames("https://t.example/collect?dpl=dpl_8sHq2LkV9pRx4Wc8Nb1Hd6"), ["dpl"], "the same name off a Next.js asset still counts");
  assert.deepEqual(queryNames("https://t.example/?p=FOXM5344109408&divId=botr_VmnBN7sf_hmicJcvf_div"), ["p", "divId"]);
  assert.deepEqual(queryNames("https://t.example/p?kit=6xK3dSBYKcSVTLCoeQqfX1RY&search=a8Fj29dkLq0Zx", "Image"), ["kit", "search"]);
  assert.deepEqual(bodyNames(JSON.stringify({filters: "user:a8Fj29dkLq0Zx"}), {path: "/collect"}), ["filters"]);
  assert.deepEqual(bodyNames(JSON.stringify({title: "Ceasefire talks resume in Cairo, 2026 | BBC News", client_hints: {brands: [{brand: "Not)A;Brand99"}]}, visit_id: "a8Fj29dkLq0Zx"})), ["visit_id"]);
  const form = "https://forms.example/md-form/website/1.2.0/index.html?domainsListRelativePath=";
  assert.deepEqual(queryNames(`${form}${encodeURIComponent("..|..|..|wdcus/115384/onsite")}`), []);
  assert.deepEqual(queryNames(`${form}a8Fj29dkLq0Zx`), ["domainsListRelativePath"]);
  const font = `inter/inter_n4.woff2?h1=${Buffer.from("store.example.com").toString("base64").replace(/=+$/, "")}&hmac=${"5a6b6a5f6ffa6a23".repeat(4)}`;
  assert.deepEqual(queryNames(`https://fonts.shopifycdn.com/${font}`), []);
  assert.deepEqual(queryNames(`https://t.example/${font}`), ["h1", "hmac"], "only on that font host");
  assert.deepEqual(queryNames("https://fonts.shopifycdn.com/inter/inter_n4.woff2?h1=a8Fj29dkLq0Zx"), ["h1"], "not a shop's domain");
});

test("a visit goes on to two content pages of the same site, not to sign-in, cart or legal pages", () => {
  const picked = pickInner(["https://www.news.example/", "https://www.news.example/#top", "https://www.news.example/login", "https://www.news.example/subscription/offers",
    "https://www.news.example/world", "https://other.example/world/a-long-story-here", "https://www.news.example/privacy-policy",
    "https://www.news.example/world/2026/12/ceasefire-talks-resume-today", "https://www.news.example/world/2026/12/another-story-of-the-day",
    "https://www.news.example/sport/2026/12/the-cup-final-report", "https://www.news.example/report.pdf"], "https://www.news.example/");
  assert.deepEqual(picked, ["https://www.news.example/world/2026/12/ceasefire-talks-resume-today", "https://www.news.example/sport/2026/12/the-cup-final-report"]);
  assert.deepEqual(pickInner(["https://shop.example/deals"], "https://shop.example/"), ["https://shop.example/deals"]);
  assert.deepEqual(pickInner([], "https://shop.example/"), []);
});

test("a site this Mac sends nowhere is named as this Mac's block, a refusal of headless browsers as the site's", async () => {
  const at = (...addresses) => async () => addresses.map((address) => ({address}));
  assert.equal(await blockedHere("a.example", at("::1", "127.0.0.1")), true);
  assert.equal(await blockedHere("a.example", at("0.0.0.0", "::")), true);
  assert.equal(await blockedHere("a.example", at("93.184.216.34")), false);
  assert.equal(await blockedHere("a.example", async () => { throw new Error("ENOTFOUND"); }), false);
  assert.match(loadCause(["the page did not load"], true), /^this Mac's own filter blocks the site/);
  assert.match(loadCause(["HTTP 402", "HTTP 402"], false), /^the site refuses headless browsers/);
  assert.match(loadCause(["the page did not load (net::ERR_TIMED_OUT)"], false), /second try/);
});

test("a second browser proves an identifier: repeated by the first on the revisit, different in the second", async () => {
  const visit = (uid, nonce, stage) => [
    {url: `https://px.t.example/p?uid=${uid}&nonce=${nonce}&family=Roboto%3A400%2C700&only=Zx81Qp77Lm`, type: "Image", responded: true, stage},
    {url: `https://px.t.example/c`, type: "XHR", error: "net::ERR_BLOCKED_BY_CLIENT", stage, body: JSON.stringify({device: {id: `${uid}-body`}})},
    {url: "https://px.c.example/j", type: "Script", responded: true, stage, header: `_sid=${uid}; theme=darkmode9`}];
  const a = [...visit("a8Fj29dkLq0Zx", "n1q9w8e7r6", "home"), ...visit("a8Fj29dkLq0Zx", "m5t4y3u2i1", "revisit")];
  const b = [...visit("Qm7Tz2LkV9pRx", "z0x9c8v7b6", "home"), ...visit("Qm7Tz2LkV9pRx", "p0o9i8u7y6", "revisit")]
    .map((r) => ({...r, url: r.url.replace("&only=Zx81Qp77Lm", "")}));
  const found = await prove(a, b, {outcome, redact: redactPath});
  assert.deepEqual(found["px.t.example"].proven, ["query uid"], "not the font list both send, nor the per-load nonce");
  assert.deepEqual(found["px.t.example"].unjudged, ["query only"], "the second browser never sent it");
  assert.deepEqual(found["px.t.example"].samples, ["Image /p [query uid]"], "the body id was blocked before sending, and values are never kept");
  assert.deepEqual(found["px.c.example"].proven, ["cookie _sid"]);
  assert.ok(!JSON.stringify(found).includes("a8Fj29dkLq0Zx"));
});

test("a clock rounded to the minute is not proof; a moment kept to the second is", async () => {
  const now = Date.UTC(2026, 11, 5, 18, 50, 12), frame = String(Date.UTC(2026, 11, 5, 18, 45) / 1000), later = String(Date.UTC(2026, 11, 5, 18, 55) / 1000);
  const born = String(Date.UTC(2026, 11, 5, 18, 49, 37) / 1000), bornLater = String(Date.UTC(2026, 11, 5, 18, 53, 11) / 1000);
  const visit = (ts, first) => ["home", "revisit"].map((stage) => ({url: `https://maps.t.example/tile?ts=${ts}&first=${first}`, type: "Fetch", responded: true, stage}));
  const found = await prove(visit(frame, born), visit(later, bornLater), {outcome, redact: redactPath, now});
  assert.deepEqual(found["maps.t.example"].proven, ["query first"]);
});

test("with a second browser the report leads with what it proves, and names the network layers it ran under", () => {
  const layers = {dnsFilter: "on", systemProxy: "on", vpn: "on", vpnBlockers: "off"};
  const px = (proven) => host("px.example", {id: 2, idReached: 2, idNames: {"query uid": 2}, idRequests: {"Image /p [query uid]": 2},
    proof: {proven, unjudged: proven.length ? [] : ["query sid"], samples: proven.length ? ["Image /p [query uid]"] : []}});
  const rec = {started: "2026-12-05T10:00:00.000Z", sample: {date: "2026-12-05"}, sites: [{url: "https://a.example/", category: "news",
    configs: {chrome: {proof: "compared", layers, hosts: {"p.px.example": px(["query uid"])}}, standard: {proof: "compared", layers, hosts: {"p.px.example": px([])}}}}]};
  const r = realSummary(rec);
  assert.deepEqual([r.compared, r.totals.chrome.provenTrackers, r.totals.standard.provenTrackers, r.totals.standard.unjudged, r.totals.standard.idTrackers], [1, 1, 0, 1, 1]);
  assert.match(realLead(rec).title, /^On 1 real sites, Standard lets 0 trackers receive a value that follows this browser; plain Chrome, 1$/);
  assert.match(realSection(rec), /DNS filter on, system proxy on, VPN on, VPN&#39;s own blockers off \(2\)/);
  assert.match(realSection(rec), /Neutralised only: sent, then blocked at the response/);
});

test("the layers in front of Chrome are read as on or off, never as addresses", async () => {
  const lookup = async (name) => [{address: name === "doubleclick.net" ? "0.0.0.0" : "93.184.216.34"}];
  const exec = async (file, args) => /scutil/.test(file) ? "  HTTPSEnable : 1\n  HTTPSProxy : 127.0.0.1" : args[0] === "status" ? "Connected\n  Relay: x" : "Custom DNS: no\n  Block ads: false\n  Block trackers: true";
  assert.deepEqual(await readLayers({lookup, exec}), {dnsFilter: "on", systemProxy: "on", vpn: "on", vpnBlockers: "on"});
  assert.deepEqual(await readLayers({lookup: async () => { throw Object.assign(new Error("x"), {code: "EAI_AGAIN"}); }, exec: async () => null}),
    {dnsFilter: "unknown", systemProxy: "unknown", vpn: "unknown", vpnBlockers: "unknown"});
});
