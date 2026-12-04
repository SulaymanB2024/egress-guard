"use strict";
// Cross-site tracker learning: identifier detection, the three-site rule, actions, exemptions, undo and DNR output.
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../browser/core/learner.js");

const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
const ID = "a8F3kQ29xZ7mP4wL1vR6";

test("identifier-like values: random ids yes; numbers, dates, words, URLs and short values no", () => {
  for (const yes of [ID, "GA1.2.1234567890.1733050000x", "550e8400-e29b-41d4-a716-446655440000", "dGhpcyBpcyBhIHRlc3Q9PQ5x"]) {
    assert.equal(L.identifierLike(yes), true, yes);
  }
  for (const no of ["1733050000000", "2026-12-01T10:00:00Z", "checkout-success", "https://example.com/a", "example.com",
    "short1A", "true", "aaaaaaaaaaaaaaaa", "ABCDEFGHIJKLMNOP", null, 42]) {
    assert.equal(L.identifierLike(no), false, String(no));
  }
});

test("browser constants are not identifiers: the user agent and client-hint brand lists are the same for everyone", () => {
  for (const no of ["Google Chrome;158.0.8127.108|Not.A/Brand;99.0.0.0|Chromium;158.0.8127.108",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    '"Chromium";v="158", "Not.A/Brand";v="99", "Google Chrome";v="158"']) {
    assert.equal(L.identifierLike(no), false, no);
  }
  // As Google's tags send it (uafvl) to the same party from two sites: no shared identifier.
  const s = L.createState(), url = (site) => `https://ads.example/collect?uafvl=${encodeURIComponent("Google Chrome;158.0.8127.108|Chromium;158.0.8127.108")}&dt=${site}`;
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(s, {site, party: "ads.example", type: "xmlhttprequest", ids: L.queryIdentifiers(url(site)), now: NOW});
  assert.equal(L.learned(s).length, 0);
});

test("page-written lists are not identifiers: Google Fonts family values and polyfill feature lists", () => {
  for (const no of ["Roboto:wght@400;500;700;900", "Open Sans:ital,wght@0,400;0,700;1,400", "Roboto:400,700|Open Sans:400italic",
    "Material Symbols Outlined:opsz,wght,FILL,GRAD@20..48,100..700,0..1,-50..200", "Noto Sans JP:wght@400;700|IBM Plex Mono",
    "default,es2015,es2016,Array.prototype.includes,Object.entries,IntersectionObserver,Intl.~locale.en,fetch|always"]) {
    assert.equal(L.identifierLike(no), false, no);
  }
  // Ids that only look a little like those still count.
  for (const yes of ["Ab:x7Kq9Zp2LmN4wQ", "aB3dE5fG7h,iJ9kL1mN3o", "Zx81kP0qL2mN7rT4"]) assert.equal(L.identifierLike(yes), true, yes);
  assert.deepEqual(L.queryIdentifiers("https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700;900&display=swap"), []);
});

test("a site's own static and API domains are its company, not third parties", () => {
  for (const [site, party] of [["theguardian.com", "guim.co.uk"], ["target.com", "targetimg1.com"], ["foxnews.com", "strike.fox"], ["piano.io", "tinypass.com"]]) {
    assert.equal(L.related(site, party), true, `${site} ${party}`);
    const s = L.createState();
    for (let i = 0; i < 4; i++) L.observe(s, {site, party, type: "xmlhttprequest", cookie: true, now: NOW});
    assert.equal(s.parties[party], undefined, `${party} is never recorded on ${site}`);
  }
  assert.equal(L.related("bbc.com", "piano.io"), false, "Piano is still a third party on the sites that use it");
});

test("google.com is never learned: reCAPTCHA and Google sign-in live there, and its tracking paths are on the lists", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example", "d.example"]) {
    assert.equal(L.observe(s, {site, party: "google.com", type: "sub_frame", cookie: true, now: NOW}), null);
  }
  assert.equal(L.learnable("google.com"), false);
  assert.equal(L.learned(s).length, 0);
});

test("a party learned before it joined NEVER_LEARN is forgotten and never compiled", () => {
  const s = L.createState();
  s.parties["google.com"] = {seen: NOW, total: 40, content: 30, sites: {"a.example": {at: NOW, why: ["cookie"]}}, ids: {}, learnedAt: NOW, action: "strip"};
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(s, {site, party: "newtracker.example", type: "ping", cookie: true, now: NOW});
  const enforced = [{subject: "google.com", tier: "T1", off: []}, {subject: "newtracker.example", tier: "T1", off: []}];
  const rules = L.compile(s, {firstId: 1, priority: 5, enforced});
  assert.deepEqual(rules.flatMap((r) => r.condition.requestDomains), ["newtracker.example"]);
  assert.deepEqual(L.learned(s).map((e) => e.party), ["newtracker.example"]);
  assert.equal(L.prune(s, NOW), 1);
  assert.equal(s.parties["google.com"], undefined);
  assert.ok(s.parties["newtracker.example"]);
});

test("the user's own sites are not learned: a site opened as the page on two days is the user's session, not a tracker", () => {
  const DAY = 86400000, s = L.createState(), sites = ["github.com", "coinbase.com", "youtube.com"];
  // chatgpt.com in its side panel on other sites: the owner's own session cookie went with every request (Dec 2026).
  for (const site of sites) L.observe(s, {site, party: "chatgpt.com", type: "xmlhttprequest", cookie: true, now: NOW});
  assert.deepEqual(L.learned(s, NOW).map((e) => e.party), ["chatgpt.com"], "learned on the third site, as before");
  assert.equal(L.related("chatgpt.com", "oaistatic.com"), true, "OpenAI's static domain is OpenAI's company");
  assert.equal(L.visit(s, "chatgpt.com", NOW - DAY), false, "one day of visits is not enough: a bounce through a tracker is one visit");
  assert.equal(L.ownSite(s, "chatgpt.com", NOW - DAY), false);
  assert.equal(L.visit(s, "chatgpt.com", NOW - DAY + 3600000), false, "a second visit the same day is still one day");
  assert.equal(L.visit(s, "chatgpt.com", NOW), true, "the second day makes it the user's own site");
  assert.equal(L.ownSite(s, "chatgpt.com", NOW), true);
  assert.equal(s.parties["chatgpt.com"], undefined, "its learned evidence is dropped");
  assert.deepEqual(L.learned(s, NOW), []);
  for (const site of sites) assert.equal(L.observe(s, {site, party: "chatgpt.com", type: "ping", cookie: true, now: NOW}), null);
  assert.equal(s.parties["chatgpt.com"], undefined, "and no new evidence is kept");
  // A stored decision for it compiles to nothing; another learned party still compiles.
  for (const site of sites) L.observe(s, {site, party: "newtracker.example", type: "ping", cookie: true, now: NOW});
  s.parties["chatgpt.com"] = {seen: NOW, total: 9, content: 0, sites: {}, ids: {}, learnedAt: NOW, action: "block"};
  const enforced = [{subject: "chatgpt.com", tier: "T2", off: []}, {subject: "newtracker.example", tier: "T2", off: []}];
  assert.deepEqual(L.compile(s, {firstId: 1, priority: 5, enforced, now: NOW}).flatMap((r) => r.condition.requestDomains), ["newtracker.example"]);
  assert.equal(L.prune(s, NOW), 1, "prune drops a learned record of an own site");
  // An undone party keeps its record (the user's Allow is remembered) when it becomes an own site.
  for (const site of sites) L.observe(s, {site, party: "undone.example", type: "ping", cookie: true, now: NOW});
  L.undo(s, "undone.example");
  L.visit(s, "undone.example", NOW - DAY);
  assert.equal(L.visit(s, "undone.example", NOW), true);
  assert.equal(s.parties["undone.example"].undone, true);
  // Visits older than VISIT_DAYS expire: the site can be learned again once the user stops opening it.
  const later = NOW + (L.VISIT_DAYS + 1) * DAY;
  assert.equal(L.ownSite(s, "chatgpt.com", later), false);
  L.prune(s, later);
  assert.equal(s.visits["chatgpt.com"], undefined);
  for (const site of sites) L.observe(s, {site, party: "chatgpt.com", type: "ping", cookie: true, now: later});
  assert.deepEqual(L.learned(s, later).map((e) => e.party), ["chatgpt.com", "newtracker.example"]);
});

test("visit bookkeeping: bounded, only registrable names, and old state without visits still loads", () => {
  const s = L.createState();
  assert.equal(L.visit(s, "localhost", NOW), false);
  assert.deepEqual(s.visits, {});
  for (let i = 0; i < 450; i++) L.visit(s, `site${i}.example`, NOW + i);
  assert.ok(Object.keys(s.visits).length <= 400);
  const old = L.validState({schema: 1, parties: {}});
  assert.deepEqual(old.visits, {});
  assert.equal(L.ownSite(old, "x.example", NOW), false);
});

test("query identifiers skip version, size and page-state names", () => {
  const ids = L.queryIdentifiers(`https://t.tracker.example/p?uid=${ID}&v=Zx81kP0qL2mN7rT4&w=300&page=2`);
  assert.deepEqual(ids, [ID]);
  assert.deepEqual(L.queryIdentifiers("not a url"), []);
});

test("cookie headers count only identifier values under names that are not choices", () => {
  assert.equal(L.cookieIdentifies(`theme=dark; uid=${ID}`), true);
  assert.equal(L.cookieIdentifies(`OptanonConsent=${ID}; euconsent-v2=${ID}`), false);
  assert.equal(L.cookieIdentifies("lang=en; seen=1"), false);
  assert.equal(L.cookieIdentifies(""), false);
});

test("a party is learned on the third site it identifies the user on, and blocked when it serves no page content", () => {
  const s = L.createState();
  const seen = (site) => L.observe(s, {site, party: "newtracker.example", type: "ping", cookie: true, now: NOW});
  assert.equal(seen("news.example"), null);
  assert.equal(seen("news.example"), null, "the same site twice is still one site");
  assert.equal(seen("shop.example"), null);
  assert.equal(seen("blog.example"), "newtracker.example");
  const [entry] = L.learned(s);
  assert.equal(entry.action, "block");
  assert.deepEqual(entry.sites, ["blog.example", "news.example", "shop.example"]);
  assert.deepEqual(entry.why, ["cookie"]);
});

test("the same value sent from two sites is a shared identifier; page content never counts", () => {
  const s = L.createState();
  L.observe(s, {site: "a.example", party: "sync.example", type: "image", ids: [ID], now: NOW});
  assert.equal(L.learned(s).length, 0);
  L.observe(s, {site: "b.example", party: "sync.example", type: "image", ids: [ID], now: NOW});
  assert.equal(L.observe(s, {site: "c.example", party: "sync.example", type: "xmlhttprequest", ids: [ID], now: NOW}), "sync.example");
  assert.deepEqual(L.learned(s)[0].why, ["shared-id"]);

  const cdn = L.createState();
  for (const site of ["a.example", "b.example", "c.example", "d.example"]) {
    L.observe(cdn, {site, party: "widgets.example", type: "script", ids: [ID], now: NOW});
  }
  assert.equal(L.learned(cdn).length, 0, "a build hash on a shared script is not an identifier");
});

test("a party pages depend on is stripped of cookies instead of blocked, and a block softens to strip", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) {
    L.observe(s, {site, party: "cdn-with-cookie.example", type: "script", cookie: true, now: NOW});
  }
  assert.equal(L.learned(s)[0].action, "strip");

  const t = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(t, {site, party: "mixed.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(t)[0].action, "block");
  for (let i = 0; i < 3; i++) L.observe(t, {site: "a.example", party: "mixed.example", type: "stylesheet", now: NOW});
  L.observe(t, {site: "d.example", party: "mixed.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(t)[0].action, "strip");
});

test("same-company, fraud-check, payment, sign-in and consent parties are never learned", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example", "youtube.com"]) {
    for (const party of ["stripe.com", "hcaptcha.com", "cookielaw.org", "okta.com", "px-cloud.net"]) {
      assert.equal(L.observe(s, {site, party, type: "xmlhttprequest", cookie: true, now: NOW}), null, party);
    }
  }
  assert.equal(L.observe(s, {site: "youtube.com", party: "doubleclick.net", type: "ping", cookie: true, now: NOW}), null);
  assert.equal(L.related("youtube.com", "gstatic.com"), true);
  assert.equal(Object.keys(s.parties).length, 0);
});

test("undo keeps a party open for good and drops its evidence", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(s, {site, party: "x-tracker.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(s).length, 1);
  assert.equal(L.undo(s, "x-tracker.example"), true);
  assert.equal(L.learned(s).length, 0);
  for (const site of ["d.example", "e.example", "f.example"]) L.observe(s, {site, party: "x-tracker.example", type: "ping", cookie: true, now: NOW});
  assert.equal(L.learned(s).length, 0);
  assert.deepEqual(s.parties["x-tracker.example"].sites, {});
});

test("stale unlearned parties expire; learned ones stay", () => {
  const s = L.createState();
  L.observe(s, {site: "a.example", party: "old.example", type: "ping", cookie: true, now: NOW - 40 * 86400000});
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(s, {site, party: "kept.example", type: "ping", cookie: true, now: NOW - 40 * 86400000});
  assert.equal(L.prune(s, NOW), 1);
  assert.deepEqual(Object.keys(s.parties), ["kept.example"]);
});

test("compiled rules: third-party only, no top-level navigations, company sites excluded, ids and priority as given", () => {
  const s = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) {
    L.observe(s, {site, party: "pixel.example", type: "ping", cookie: true, now: NOW});
    L.observe(s, {site, party: "linkedin.com", type: "ping", cookie: true, now: NOW});
    L.observe(s, {site, party: "fonts-with-cookie.example", type: "font", cookie: true, now: NOW});
  }
  const rules = L.compile(s, {firstId: 800000, priority: 13});
  assert.equal(rules.length, 3);
  assert.deepEqual(rules.map((r) => r.id), [800000, 800001, 800002]);
  for (const rule of rules) {
    assert.equal(rule.priority, 13);
    assert.equal(rule.condition.domainType, "thirdParty");
    assert.equal(rule.condition.resourceTypes.includes("main_frame"), false);
  }
  const linkedin = rules.find((r) => r.condition.requestDomains.includes("linkedin.com"));
  assert.equal(linkedin.action.type, "block");
  assert.ok(linkedin.condition.excludedInitiatorDomains.includes("microsoft.com"));
  const strip = rules.find((r) => r.action.type === "modifyHeaders");
  assert.deepEqual(strip.condition.requestDomains, ["fonts-with-cookie.example"]);
  assert.deepEqual(strip.action.requestHeaders, [{header: "cookie", operation: "remove"}]);
  assert.throws(() => L.compile(s, {}));
});

test("state validation and bounds", () => {
  assert.deepEqual(L.validState(null), L.createState());
  assert.deepEqual(L.validState({schema: 9}), L.createState());
  const s = L.createState();
  for (let i = 0; i < 1600; i++) L.observe(s, {site: "a.example", party: `p${i}.example`, type: "ping", cookie: true, now: NOW + i});
  assert.ok(Object.keys(s.parties).length <= 1500);
});

test("cookie-store evidence matches the old header test for cookies Chrome sends to third parties", () => {
  const sent = {sameSite: "no_restriction", secure: true};
  // The header the old listener read and the cookie store the worker reads now give the same answer for third-party cookies.
  for (const [header, jar] of [
    [`theme=dark; uid=${ID}`, [{name: "theme", value: "dark", ...sent}, {name: "uid", value: ID, ...sent}]],
    [`OptanonConsent=${ID}; euconsent-v2=${ID}`, [{name: "OptanonConsent", value: ID, ...sent}, {name: "euconsent-v2", value: ID, ...sent}]],
    ["lang=en; seen=1", [{name: "lang", value: "en", ...sent}, {name: "seen", value: "1", ...sent}]],
    [`uid=${encodeURIComponent("x" + ID + "/=")}`, [{name: "uid", value: encodeURIComponent("x" + ID + "/="), ...sent}]],
  ]) assert.equal(L.cookiesIdentify(jar), L.cookieIdentifies(header), header);
  // Cookies Chrome would not send in a third-party request are not evidence: Lax or unset SameSite, not Secure, partitioned.
  assert.equal(L.cookiesIdentify([{name: "uid", value: ID, sameSite: "lax", secure: true}]), false);
  assert.equal(L.cookiesIdentify([{name: "uid", value: ID, sameSite: "unspecified", secure: true}]), false);
  assert.equal(L.cookiesIdentify([{name: "uid", value: ID, sameSite: "no_restriction", secure: false}]), false);
  assert.equal(L.cookiesIdentify([{name: "uid", value: ID, ...sent, partitionKey: {topLevelSite: "https://a.example"}}]), false);
  assert.equal(L.cookiesIdentify(null), false);
  // A parsed URL is read without parsing it again.
  assert.deepEqual(L.queryIdentifiers(new URL(`https://t.tracker.example/p?uid=${ID}`)), [ID]);
  assert.deepEqual(L.queryIdentifiers(new URL("https://t.tracker.example/p")), []);
});

test("compiled rules follow tier decisions: strip at T1, block only at T2, lifted sites excluded", () => {
  const state = L.createState();
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(state, {site, party: "beacon.example", type: "ping", ids: [ID], now: NOW});
  for (const site of ["a.example", "b.example", "c.example"]) L.observe(state, {site, party: "widget.example", type: "script", cookie: true, now: NOW});
  assert.deepEqual(L.learned(state).map((x) => `${x.party}:${x.action}`), ["beacon.example:block", "widget.example:strip"]);
  const opts = {firstId: 800000, priority: 16};
  assert.deepEqual(L.compile(state, {...opts, enforced: []}), [], "nothing in shadow acts");
  const t1 = L.compile(state, {...opts, enforced: [{subject: "beacon.example", tier: "T1", off: []}]});
  assert.deepEqual(t1.map((r) => r.action.type), ["modifyHeaders"], "a block party at T1 only loses its cookies");
  const t2 = L.compile(state, {...opts, enforced: [{subject: "beacon.example", tier: "T2", off: ["d.example"]}, {subject: "widget.example", tier: "T2", off: []}]});
  const block = t2.find((r) => r.action.type === "block"), strip = t2.find((r) => r.action.type === "modifyHeaders");
  assert.deepEqual(block.condition.requestDomains, ["beacon.example"]);
  assert.deepEqual(block.condition.excludedTopDomains, ["d.example"], "lifted on the site where it broke");
  assert.deepEqual(strip.condition.requestDomains, ["widget.example"], "a party pages load content from never blocks, whatever its tier");
  assert.equal(strip.condition.excludedTopDomains, undefined);
  assert.deepEqual(L.compile(state, {...opts, enforced: [{subject: "unknown.example", tier: "T2", off: []}]}), [], "only learned parties compile");
});
