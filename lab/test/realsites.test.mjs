import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {outcome, byHost, realSummary, referenceLists, queryNames, cookieNames, bodyNames, redactPath, refusal, SAMPLE} from "../lib/realsites.mjs";
import {realSection, realLead} from "../lib/report.mjs";

test("the sample is dated, about sixty sites, each a home page with a category", () => {
  const sample = JSON.parse(fs.readFileSync(SAMPLE, "utf8"));
  assert.match(sample.date, /^\d{4}-\d{2}-\d{2}$/);
  assert.ok(sample.sites.length >= 55 && sample.sites.length <= 65);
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
    id: 2, idReached: 1, idExtension: 1, idNetwork: 0, idNames: {"query uid": 1}, idRequests: {"Image /p [query uid]": 1}, types: {Image: 2, Ping: 1}});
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
  assert.deepEqual(r.totals.chrome, {attempted: 3, extension: 0, network: 0, reached: 3, id: 4, idExtension: 0, idNetwork: 0, idReached: 4,
    hosts: 3, hostsReached: 3, extHosts: 0, netHosts: 0, idHosts: 3, idParties: 2, listedHosts: 1, listedExt: 0, listedNet: 0, listedReached: 1, malwareHosts: 0, malwareReached: 0});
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
  assert.match(lead.title, /^On 2 real sites, Standard lets an identifier reach 1 third party; plain Chrome, 2$/);
  for (const label of ["third parties that received an identifier", "requests that carried one", "third-party requests that reached a server", "listed ad and tracker hosts reached"]) assert.match(lead.figures, new RegExp(label));
  assert.equal(realLead(null), null);
  assert.match(realSection(record, {"new.example": {verdict: "leave", reason: "sign-in"}}), /left on purpose<\/b> sign-in/);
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
