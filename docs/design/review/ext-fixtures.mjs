// Fixture states for capturing the real extension pages (browser/*.html) with a stubbed extension API.
// Used by capture.mjs --extension. Strings are real and awkward on purpose: a 70-character hostname, an IDN host in
// punycode, long paths, 9,999+ counts and the longest list names the build ships.
const day = (d) => Date.UTC(2026, 10, d, 9) / 1000;
const sha = (seed) => (seed.repeat(64)).slice(0, 64);

export const LISTS = [
  {id: "threats", label: "Malware and phishing", name: "HaGeZi Threat Intelligence (Medium), URLhaus malware hosts (malware-filter), Phishing Army", domains: 412880, rules: 9, published_at: day(18),
    sources: [{name: "HaGeZi Threat Intelligence (Medium)", sha256: sha("4f1c9a0e"), last_modified: "2026-11-18T06:12:00.000Z"},
      {name: "URLhaus malware hosts (malware-filter)", sha256: sha("a9e2b7d1"), last_modified: "2026-11-19T02:40:00.000Z"},
      {name: "Phishing Army", sha256: sha("0c7f3e55"), last_modified: "2026-11-19T11:05:00.000Z"}]},
  {id: "trackers", label: "Ads and trackers", name: "HaGeZi Multi PRO++", domains: 236117, rules: 5, published_at: day(18),
    sources: [{name: "HaGeZi Multi PRO++", sha256: sha("77d0be12"), last_modified: "2026-11-18T05:00:00.000Z"}]},
  {id: "cname", label: "Disguised trackers", name: "AdGuard CNAME-cloaked trackers", domains: 61204, rules: 2, published_at: day(19),
    sources: [{name: "AdGuard CNAME-cloaked trackers", sha256: sha("e3b0c442"), last_modified: "2026-11-19T08:00:00.000Z"}]},
  {id: "filters", label: "URL filters", name: "EasyPrivacy, AdGuard disguised click-throughs", domains: 0, rules: 4210, updated_at: day(20),
    sources: [{name: "EasyPrivacy", sha256: sha("19ab84c0"), last_modified: "2026-11-20T07:30:00.000Z"},
      {name: "AdGuard disguised click-throughs", sha256: sha("5d2e6f90"), last_modified: "2026-11-20T07:30:00.000Z"}]},
];
const CATEGORIES = {threats: "Malware and phishing", trackers: "Ads and trackers", cname: "Disguised trackers", "fp-trackers": "First-party tracker script",
  easyprivacy: "Tracking request", easylist: "Ad request", replay: "Fingerprinting or session replay", beacons: "Third-party beacon",
  links: "Link tracker unwrapped", surrogates: "Tracker answered by a stub", strict: "Strict mode (third party)", noscript: "Scripts off for this site",
  embeds: "Embed held until clicked", user: "Your rules"};
const TYPES = ["beacon", "ping", "xmlhttprequest", "script", "image", "imageset", "stylesheet", "font", "media", "sub_frame", "object", "csp_report", "other"];

const BLOCKED = [
  {host: "publisher.example", path: "/sgtm/gtm.js", type: "script", list: "fp-trackers", count: 1},
  {host: "publisher.example", path: "/g/collect", type: "image", list: "fp-trackers", count: 3},
  {host: "securepubads.g.doubleclick.net", path: "/pagead/managed/js/gpt/m202611180101/pubads_impl.js", type: "script", list: "trackers", count: 1},
  {host: "tracker-fixture.test", path: "/p.gif", type: "image", list: "trackers", count: 2},
  {host: "publisher.example", path: "/hotjar-123.js", type: "script", list: "replay", count: 1},
  {host: "ads.example.test", path: "/banner.js", type: "script", list: "easylist", count: 3},
  {host: "metrics.example.test", path: "/collect", type: "image", list: "easyprivacy", count: 4},
];

export const BASE = {
  host: "publisher.example", site: "publisher.example", lists: LISTS, categories: CATEGORIES, types: TYPES, feedback: "debug", blocked: BLOCKED,
  mode: "standard", siteMode: null, defaultMode: "standard", strictAllowed: [], scannedDirect: false, generic: true, rebuilt: false,
  cleaning: {on: true, links: 11, cookies: 0},
  requestRules: [{id: "r1", kind: "request", host: "cdn.segment.com", path: "/v1/t", types: ["beacon", "xmlhttprequest"]}],
  cosmeticRules: [],
  exceptions: [{id: "e1", host: "tracker-fixture.test", path: "/p.gif", type: "image", msLeft: 12 * 60000}],
};
export const PAGE = {site: "publisher.example", paused: false, reason: "", hidden: 2, shown: 0, protectedRules: [], overbroadRules: [],
  generic: {available: true, on: true, wanted: true, slots: 2}};

const LONG_HOST = "accounts.internal-billing-portal.eu-west1.cdn.example-enterprise.co.uk";   // 70 characters
const IDN_HOST = "xn--pypal-4ve.com";
const many = (n) => Array.from({length: n}, (_, i) => ({host: `ads${i}.tracker-network-${i}.example`, path: `/v${i}/pixel/${"a".repeat(i % 7 + 3)}/collect.gif`, type: i % 3 ? "image" : "script", list: i % 4 ? "trackers" : "cname", count: 1 + (i % 3)}));

/** The learning loop at work: two learned blocks on this page, a confirmed consent rejection, and a mix of tiers. */
const LEARNING = {...BASE,
  blocked: [...BLOCKED, {host: "sync.cross-site-fixture.test", path: "/id/match", type: "image", list: "learned", count: 2}],
  consent: {on: true, tab: {state: "rejected", verified: "rejected", cmp: "OneTrust"}},
  learning: {on: true, counts: {shadow: 2, active: 3, demoted: 1, undone: 0},
    learned: [{party: "sync.cross-site-fixture.test", tier: "T2", state: "acting", why: ["shared-id"], sites: 5},
      {party: "pixel.retarget-fixture.test", tier: "T1", state: "acting", why: ["cookie"], sites: 3},
      {party: "cdn.widget-fixture.test", tier: "T1", state: "stopped", why: ["cookie"], sites: 4}],
    decorations: [{name: "mc_eid", state: "watching", sites: 4}, {name: "_hsenc", state: "acting", sites: 6}],
    cookies: [{name: "_uetvid", party: "bat.bing.com", state: "watching", sites: 3}], urls: []},
  week: {blocked: 1284, threats: 2, links: 240, cookies: 57, consent_rejected: 18, consent_confirmed: 16, consent_corrected: 1, email_direct: 9, email_stopped: 2},
};

/** Popup scenarios: [name, state, page status, url, setup JS run after render]. */
export const POPUP = [
  ["main", LEARNING, PAGE, "https://publisher.example/article/2026/council-plan"],
  ["blocked", BASE, PAGE, null, "tab:blocked"],
  ["blocked-focus", BASE, PAGE, null, "tab:blocked;focusrow:1"],
  ["rules", {...BASE, cosmeticRules: [{id: "c1", kind: "cosmetic", selector: "article.card.teaser[data-ad-slot]"}]}, PAGE, null, "tab:blocked"],
  ["rules-add", BASE, PAGE, null, "tab:blocked;add"],
  ["settings", BASE, PAGE, null, "tab:settings"],
  ["blocked-empty", {...BASE, host: "docs.python.org", site: "python.org", blocked: [], requestRules: [], exceptions: [], cleaning: {on: true, links: 0, cookies: 0}},
    {...PAGE, hidden: 0, generic: {available: true, on: true, wanted: true, slots: 0}}, null, "tab:blocked"],
  ["longhost", {...BASE, host: LONG_HOST, site: "example-enterprise.co.uk", mode: "strict",
    blocked: [...many(40), {host: LONG_HOST, path: "/static/js/vendor/analytics/2026-11-20/session-recorder.bundle.min.js", type: "script", list: "replay", count: 9999},
      {host: IDN_HOST, path: "/signin/session/expired/redirect/continue", type: "image", list: "trackers", count: 12}],
    cleaning: {on: true, links: 12480, cookies: 9999}}, {...PAGE, hidden: 10234}, null],
  ["longhost-blocked", null, null, null, "same:longhost;tab:blocked"],
  ["idn", {...BASE, host: IDN_HOST, site: IDN_HOST}, PAGE, null],
  ["threat", {...BASE, blocked: [{host: "cdn.bad-fixture.example", path: "/payload/loader.js", type: "script", list: "threats", count: 1}, ...BLOCKED]}, PAGE, null],
  ["threat-blocked", null, null, null, "same:threat;tab:blocked;focusrow:0"],
  ["packed", {...BASE, feedback: "counts", blocked: [], counts: {threats: 1, trackers: 24, cname: 3, "fp-trackers": 6}}, PAGE, null],
  ["packed-blocked", null, null, null, "same:packed;tab:blocked"],
  ["badge", {...BASE, feedback: "badge", blocked: []}, PAGE, null],
  ["badge-blocked", null, null, null, "same:badge;tab:blocked"],
  ["reduced", {...BASE, rebuilt: true}, PAGE, null],
  // Six reasons with a rebuilt callout: the least-blocked reasons must move behind "more in Blocked" so the level
  // control stays above the fold.
  ["crowded", {...BASE, rebuilt: true, feedback: "counts", blocked: [],
    counts: {threats: 1, trackers: 24, cname: 3, replay: 6, links: 2, user: 1, noscript: 4}}, PAGE, null],
  ["paused", {...BASE, mode: "relaxed", resumeMode: "standard", paused: Date.UTC(2026, 10, 20, 21, 42)}, {...PAGE, hidden: 0, generic: {available: true, on: false, wanted: false, slots: 0}}, null],
  ["hiding-restored", BASE, {...PAGE, paused: true, reason: "Restored for this page load."}, null, "tab:blocked"],
  ["broke", {...BASE, suspect: {hosts: ["cdn.widget-fixture.test", "api.checkout-fixture.test", "pixel.tracker-fixture.test"], at: day(0)}}, PAGE, "https://publisher.example/article/2026/council-plan"],
  // Blocks eased on this site after they kept breaking it (worker/easing.js), each with Block again.
  ["eased", {...BASE, eased: [{host: "cdn.widget-fixture.test", list: "trackers", why: "paused, 2 times"},
    {host: "api.checkout-fixture.test", list: "easyprivacy", why: "reloaded just after a block, 2 times"}]}, PAGE, "https://publisher.example/article/2026/council-plan"],
  ["learning", LEARNING, PAGE, "https://publisher.example/article/2026/council-plan"],
  ["learning-tab", null, null, null, "same:learning;tab:learning"],
  ["stale", {...BASE, coverage: {complete: true, missing: [], stale: ["easyprivacy", "easylist"]}}, PAGE, null],
  ["unsupported", {site: null, lists: LISTS}, null, "chrome://newtab/"],
  ["firefox", {host: "publisher.example", site: "publisher.example", requestRules: [], cosmeticRules: [], exceptions: [], blocked: BLOCKED.slice(0, 3), types: TYPES}, PAGE, null],
];

/** The stub installed before the popup's scripts run. */
export function popupStub(state, page, url) {
  return `(() => {
  const state = ${JSON.stringify(state)}, page = ${JSON.stringify(page)}, url = ${JSON.stringify(url || "https://" + ((state && state.host) || "publisher.example") + "/article")};
  window.chrome = {runtime: {id: "capture", sendMessage: async (m) => m.type === "popup-state" ? JSON.parse(JSON.stringify(state)) : {ok: true}},
    tabs: {query: async () => [{id: 1, url}], sendMessage: async () => page ? JSON.parse(JSON.stringify(page)) : null, get: async () => ({id: 1, url})}};
  window.close = () => {};
})();`;
}

export const WARNING_STUB = `window.chrome={runtime:{sendMessage:async(m)=>m.type==="warning-info"?{list:{label:"Malware and phishing",name:"HaGeZi Threat Intelligence (Medium)",published_at:${day(18)}},minutes:10}:{}},tabs:{update:async()=>{}}};`;
export const UNWRAP_STUB = `window.chrome={runtime:{sendMessage:async(m)=>m.type==="unwrap-config"?{scannedDirect:false}:m.type==="check-destination"?{threat:false}:{ok:true}}};`;
export const CHOICE_STUB = `window.chrome={runtime:{sendMessage:async(m)=>m.type==="unwrap-config"?{scannedDirect:false}:m.type==="check-destination"?{threat:false}:{ok:false,explicitChoice:true}}};`;
export const REFUSED_STUB = "window.chrome={tabs:{update:async()=>({})}};";

export const WELCOME_STUB = `window.chrome={runtime:{sendMessage:async(m)=>m.type==="welcome-state"?{check:{state:"on",enabled:17,expected:17,entries:2639722},requestedDefaultMode:"standard",consent:true,learning:true}:{ok:true}},action:{getUserSettings:async()=>({isOnToolbar:false})},tabs:{getCurrent:async()=>null}};`;

// Synthetic local aggregates, using the worker's actual storage schemas. No browsing history from the Mac.
export function privacyStub(empty = false) {
  const now = Date.now(), ago = (days) => now - days * 86400000;
  const localDay = (days) => {
    const d = new Date(ago(days));
    return [d.getFullYear(), String(d.getMonth()+1).padStart(2,"0"), String(d.getDate()).padStart(2,"0")].join("-");
  };
  const days = Object.fromEntries([80, 138, 212, 95, 320, 244, 195].map((blocked, i) => [localDay(6-i),
    {blocked, threats: i === 2 || i === 5 ? 1 : 0, links: 26+i*3, cookies: 4+i, consent_rejected: i+1, consent_confirmed: i}]));
  // Companies the learner saw receive an identifier, on how many sites, and what learning has done about each.
  const SEEN = [["bing.com", 7, "T2"], ["criteo.com", 6, "T2"], ["tiktok.com", 5, "T1"], ["adnxs.com", 5, "T1"], ["pinterest.com", 4, "T0"],
    ["taboola.com", 3, "T0"], ["hubspot.com", 3, null], ["klaviyo.com", 2, null], ["rubiconproject.com", 2, null]];
  const SITES = ["news.example", "shop.example", "recipes.example", "travel.example", "forum.example", "weather.example", "sports.example"];
  const parties = Object.fromEntries(SEEN.map(([domain, n], i) => [domain, {seen: ago(i % 6), total: n,
    sites: Object.fromEntries(SITES.slice(0, n).map((site, j) => [site, {at: ago((i + j) % 6), why: [j % 2 ? "shared-id" : "cookie"]}])), ids: {}}]));
  const decisions = Object.fromEntries(SEEN.filter(([, , tier]) => tier).map(([domain, , tier], i) => ["party:" + domain, {kind: "party", tier,
    max: "T2", created: ago(tier === "T0" ? 2 : 14), since: ago(tier === "T2" ? 1 : tier === "T1" ? 3 : 2)}]));
  const local = empty ? {} : {egressGuardWeek: {schema: 1, days}, egressGuardLearner: {schema: 1, parties},
    egressGuardLearning: {tiers: {schema: 1, decisions}}};
  const session = empty ? {} : {egressGuardReportContext: {at: now, sources: [{name: "EasyList", at: ago(1)},
    {name: "EasyPrivacy", at: ago(2)}, {name: "HaGeZi Multi PRO++", at: ago(4)}, {name: "URLhaus", at: ago(11)}]}};
  return `(() => {
    const local = ${JSON.stringify(local)}, session = ${JSON.stringify(session)};
    const read = store => async keys => Object.fromEntries((Array.isArray(keys) ? keys : [keys]).filter(k=>k in store).map(k=>[k,store[k]]));
    window.chrome = {
      storage:{local:{get:read(local)},session:{get:read(session)},onChanged:{addListener(){}}},
      declarativeNetRequest:{onRuleMatchedDebug:{}},
      runtime:{sendMessage:async m=>{
        if(m.type.startsWith("browser-privacy-hardening-")) return {schema:1,control:"high-entropy-client-hints",enabled:false,
          state:"inactive",rulesConfirmed:true,experimental:true,behaviorVerified:false,installed:false,observedRuleCount:0};
        if(m.type.startsWith("browser-privacy-")) return {schema:1,state:"applied",permission:true,saved:true,selected:["third-party-cookies"],
          rows:EGBrowserPrivacy.CATALOG.map(s=>({id:s.id,supported:true,state:"confirmed",selected:s.id==="third-party-cookies",
            effective:s.id==="third-party-cookies",owned:s.id==="third-party-cookies",value:s.value,levelOfControl:"controlled_by_this_extension"}))};
        return {ok:true};
      }}
    };
  })();`;
}

const safelinks = (dest) => "https://nam02.safelinks.protection.outlook.com/?url=" + encodeURIComponent(dest) + "&data=05%7C02%7Cj.doe%40contoso.example%7C9f2c%7C0&sdata=kQ3vZ7&reserved=0";
/** Site reset: the plan the worker returns, and a finished reset. */
const RESET_STUB = `window.chrome = {runtime: {sendMessage: async (m) => m.type === "site-reset-plan"
  ? {ok: true, token: "t", site: "publisher.example", tabs: 2, publisher: ["https://publisher.example", "https://static.publisher.example", "https://www.publisher.example"],
     cache: ["https://cdn.frame.example", "https://collector.example", "https://publisher.example", "https://static.publisher.example", "https://www.publisher.example"]}
  : {ok: true, site: "publisher.example", origin: "https://publisher.example"}}};`;
/** Missed ads: three cards, one of them part of the shop. The page's own EGLocalModel validates the reply. */
const SEMANTIC_STUB = `window.chrome = {runtime: {}, tabs: {get: async () => ({id: 7, url: "https://publisher.example/reviews"}),
  onUpdated: {addListener() {}}, onRemoved: {addListener() {}},
  sendMessage: async (id, m) => m.type === "semantic-candidates" ? ({ok: true, documentId: "doc-1", domGeneration: 2, candidates: [
    {id: "candidate-1", text: "Northwind desk lamp. Warm light, three settings. Shop now.", disclosures: ["Sponsored"], accessibleLabel: "Sponsored: Northwind desk lamp", classification: "paid-placement"},
    {id: "candidate-2", text: "Ten notebooks our editors kept using this year.", disclosures: ["Partner"], accessibleLabel: "", classification: "uncertain"},
    {id: "candidate-3", text: "Your basket: 1 item, checkout.", disclosures: [], accessibleLabel: "Basket", classification: "essential-commerce"}]}) : ({ok: true, applied: 1})}};`;
const LOOK = "(async () => { const p = document.getElementById('public-page'); p.checked = true; p.dispatchEvent(new Event('change')); await __EGSemanticUI.scan(); })()";
/** Page scenarios: [name, file, query+hash, stub]. */
export const PAGES = [
  ["warning", "warning.html", "?list=threats#https://login-verify.example-phish.test/account/session?continue=%2Fwallet&ref=mail-campaign-2026-11-20", WARNING_STUB],
  ["warning-confirm", "warning.html", "?list=threats#https://login-verify.example-phish.test/account/session?continue=%2Fwallet&ref=mail-campaign-2026-11-20", WARNING_STUB, "document.getElementById('reveal').click()"],
  ["warning-long", "warning.html", `?list=threats#https://${LONG_HOST}/very/long/path/that/keeps/going/and/going/index.php?session=8f2c91d0b7a64e2f9c1d&continue=%2F`, WARNING_STUB],
  ["interstitial", "unwrap.html", "#" + safelinks("https://calendar.partner-workspace.example.com/invite/accept?event=8f2c91d0-quarterly-review&tz=America%2FChicago"), UNWRAP_STUB],
  ["interstitial-idn", "unwrap.html", "#" + safelinks("https://xn--pypal-4ve.com/signin?session=expired"), UNWRAP_STUB],
  ["interstitial-server", "unwrap.html", "#https://protect-eu.mimecast.com/s/AbCdEfGhIjKlMn?domain=calendar.partner-workspace.example.com", UNWRAP_STUB],
  ["welcome", "welcome.html", "", WELCOME_STUB],
  ["privacy", "privacy.html", "", privacyStub()],
  ["privacy-empty", "privacy.html", "", privacyStub(true)],
  ["privacy-settings", "privacy.html", "", privacyStub(), "document.getElementById('profile-controls').open = true"],
  ["reset", "site-reset.html", "?tab=1", RESET_STUB],
  ["reset-done", "site-reset.html", "?tab=1", RESET_STUB, "document.getElementById('confirm').click()"],
  ["ads", "semantic.html", "?tab=7", SEMANTIC_STUB],
  ["ads-found", "semantic.html", "?tab=7", SEMANTIC_STUB, LOOK],
  ["refused", "refused.html", "?layer=proxy&source=tracker-feed&allow=1&file=%7E%2F.config%2Fegress-guard%2Fallow.txt#https://metrics.shop-analytics.example/collect?v=2", REFUSED_STUB],
  ["refused-threat", "refused.html", "?layer=proxy&source=threat-intel&allow=0#https://login-verify.example-phish.test/account", REFUSED_STUB],
  ["interstitial-choice", "unwrap.html", "#https://click.mail.newsletter.example/ls/click?upn=u001.8f2c91d0b7a64e2f9c1d", CHOICE_STUB],
  ["unread", "unwrap.html", "#https://www.google.com/url?q=not-a-web-address-Zm9vYmFyLWVuY29kZWQtcGF5bG9hZC10aGF0LWNhbm5vdC1iZS1kZWNvZGVk&sa=D", UNWRAP_STUB],
];

/** A typical news page: the companies people know, Chrome's own match counts, two ad spaces hidden. */
const REAL_BLOCKED = [
  {host: "securepubads.g.doubleclick.net", path: "/pagead/managed/js/gpt/m202611180101/pubads_impl.js", type: "script", list: "trackers", count: 6},
  {host: "pagead2.googlesyndication.com", path: "/pagead/show_ads_impl.js", type: "script", list: "easylist", count: 3},
  {host: "www.google-analytics.com", path: "/g/collect", type: "ping", list: "easyprivacy", count: 3},
  {host: "c.amazon-adsystem.com", path: "/aax2/apstag.js", type: "script", list: "trackers", count: 4},
  {host: "connect.facebook.net", path: "/en_US/fbevents.js", type: "script", list: "trackers", count: 2},
  {host: "www.facebook.com", path: "/tr/", type: "image", list: "easyprivacy", count: 2},
  {host: "news.example", path: "/sgtm/gtm.js", type: "script", list: "fp-trackers", count: 1},
  {host: "news.example", path: "/g/collect", type: "ping", list: "fp-trackers", count: 3},
  {host: "static.criteo.net", path: "/js/ld/publishertag.js", type: "script", list: "easylist", count: 3},
  {host: "cdn.taboola.com", path: "/libtrc/news/loader.js", type: "script", list: "easylist", count: 3},
  {host: "sb.scorecardresearch.com", path: "/b", type: "image", list: "easyprivacy", count: 2},
  {host: "ib.adnxs.com", path: "/getuid", type: "image", list: "trackers", count: 2},
  {host: "script.hotjar.com", path: "/modules.js", type: "script", list: "replay", count: 1},
  {host: "fastlane.rubiconproject.com", path: "/a/api/fastlane.json", type: "xmlhttprequest", list: "trackers", count: 1},
];
export const REAL = {...BASE, host: "www.news.example", site: "news.example", blocked: REAL_BLOCKED, cleaning: {on: true, links: 11, cookies: 3},
  exceptions: [], week: {blocked: 1284, threats: 2, links: 245, cookies: 49, consent_rejected: 18, consent_confirmed: 16}};
export const REAL_PAGE = {...PAGE, site: "news.example", generic: {available: true, on: true, wanted: true, slots: 2}};
export const REAL_THREAT = {...REAL, blocked: [{host: "cdn.bad-fixture.example", path: "/payload/loader.js", type: "script", list: "threats", count: 1}, ...REAL_BLOCKED.slice(0, 5)]};
export const REAL_CLEAN = {...REAL, host: "docs.python.org", site: "python.org", blocked: [], cleaning: {on: true, links: 0, cookies: 0}};
