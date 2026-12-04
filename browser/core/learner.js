/* Cross-site tracker learning. Pure: no browser APIs.
 *
 * Lists name the trackers someone already found. This module finds the rest from what Chrome actually sends: a third
 * party (another registrable domain, not the same company as the page) that receives an identifier on THRESHOLD
 * distinct sites is following the user across sites, whatever its name or how new it is. Two kinds of evidence count:
 *   cookie     the party holds a cookie that Chrome sends in third-party requests and whose value looks like an
 *              identifier (it set it earlier and can now recognise this browser on every site that loads it);
 *   shared-id  the same identifier-like query value goes to the same party from two different sites (a synced id, a
 *              fingerprint hash or a device id passed in the URL). Only hashes of values are kept.
 * This is Privacy Badger's three-site rule applied to observed identifiers instead of cookie presence alone.
 *
 * The action depends on what the party serves. A party whose requests are beacons, pixels, pings and API calls is
 * blocked. A party that pages load scripts, styles, fonts, frames or media from keeps working but loses its cookies in
 * third-party context ("strip"), so it can no longer link visits. Requests within one company (google.com and
 * gstatic.com) are never treated as third party.
 *
 * Never learned: sign-in, payments, bot and fraud checks, consent managers (the consent module needs them to store a
 * rejection), any party the user undid, and the user's own sites: a site the user opened as the page itself on OWN_DAYS
 * different days in the last VISIT_DAYS. Its cookies in other sites' pages are the user's own session (an assistant
 * side panel, an embedded account, a sign-in), not a tracker following them; the lists still block its tracking paths. Lists, user rules and Relaxed sites keep their authority: learned rules sit
 * below user allows and Relaxed mode (core/dnr.js PRIORITY.learned).
 *
 * Stored per party: totals, up to MAX_SITES sites where an identifier was seen (to explain the decision) and 32-bit
 * hashes of identifier values (never the values). Parties that never reach the threshold expire after STALE_DAYS. */
(function (root) {
  "use strict";
  const idModel = typeof module !== "undefined" && module.exports ? require("./id-model.js") : root.EGIdModel;

  const THRESHOLD = 3;
  const MAX_PARTIES = 1500, MAX_SITES = 12, MAX_IDS = 48, MAX_ID_SITES = 4, MAX_VALUES = 8;
  const STALE_DAYS = 30;
  const ID_FLOOR = 10;   // shortest value that can count as an identifier
  const OWN_DAYS = 2, VISIT_DAYS = 30, MAX_VISITS = 400;   // the user's own sites (visit, ownSite)
  const DAY = 86400000;
  const CONTENT_TYPES = new Set(["script", "stylesheet", "font", "media", "sub_frame", "object", "webbundle"]);
  const SUBRESOURCE_TYPES = Object.freeze(["sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest",
    "ping", "csp_report", "media", "websocket", "webtransport", "webbundle", "other"]);
  // Query names that carry build versions, cache busters or page state, not a person.
  const NOT_IDS = /^(v|ver|version|rev|build|hash|cb|_|t|ts|time|timestamp|rnd|random|nonce|lang|locale|hl|format|size|w|h|width|height|q|query|page|sig|signature|token|key|apikey|api_key|client|client_id|clientid|appid|app_id|site|siteid|site_id|pid|tid|cid_v)$/i;
  // Values every user of the same browser build sends: the user agent and client-hint brand lists ("Google Chrome;158.0.1|
  // Chromium;158.0.1" in a query, or the Sec-CH-UA form). The same from every site, so they never link one browser.
  const BROWSER_CONSTANT = [/^Mozilla\/\d/, /^[^;|]{1,80};\d+(?:\.\d+)*(?:\|[^;|]{1,80};\d+(?:\.\d+)*)+$/,
    /^(?:"[^"]{1,80}";\s*v="\d+(?:\.\d+)*"\s*,?\s*)+$/];
  // Fixed lists a site writes into its own page, the same for every visitor: Google Fonts' family value ("Roboto:wght@
  // 400;700", "Open Sans:ital,wght@0,400|Lato") and polyfill feature lists ("default,es2015,Array.prototype.includes").
  const FONT_FAMILY = "(?:[A-Z][a-z]+|[A-Z]{1,4})(?:[+ ](?:[A-Z][a-z]+|[A-Z0-9]{1,4}|\\d+[a-z]*))*";
  const FONT_WEIGHT = "(?:\\d{3}(?:i|italic)?|regular|italic|bold|bolditalic)";
  const FONT_AXES = `:(?:[A-Za-z]{3,4}(?:,[A-Za-z]{3,4})*@[\\d.,;-]+|${FONT_WEIGHT}(?:,${FONT_WEIGHT})*)`;
  const FONT_SPEC = new RegExp(`^${FONT_FAMILY}(?:${FONT_AXES})?(?:\\|${FONT_FAMILY}(?:${FONT_AXES})?)*$`);
  const FEATURE = "~?[A-Za-z]+\\d*(?:\\.~?[A-Za-z]+\\d*)*(?:\\|[a-z]+)*";
  const FEATURE_LIST = new RegExp(`^${FEATURE}(?:,${FEATURE})+$`);
  // Cookie names that record a choice, never an identity (core/cookies.js NEVER).
  const CHOICE_COOKIE = /opt-?out|optout|opt_out|consent|gdpr|ccpa|usprivacy|donottrack|do_not_track|euconsent|optanon|cookieyes|cookielaw/i;

  // Registrable domains that belong to one company: requests between them are first party.
  const ENTITIES = [
    ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com", "youtube.com", "youtube-nocookie.com",
      "ytimg.com", "ggpht.com", "gmail.com", "withgoogle.com", "blogger.com", "blogspot.com", "doubleclick.net", "googlesyndication.com",
      "googleadservices.com", "googletagmanager.com", "googletagservices.com", "google-analytics.com", "recaptcha.net", "firebaseio.com",
      "firebaseapp.com", "app-measurement.com", "gvt1.com", "gvt2.com", "goo.gl", "g.co", "google.co.uk", "google.ca", "google.de"],
    ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office.net", "office365.com", "outlook.com", "sharepoint.com",
      "msn.com", "bing.com", "bing.net", "azure.com", "azureedge.net", "windows.net", "msauth.net", "msftauth.net", "skype.com", "xbox.com",
      "linkedin.com", "licdn.com", "github.com", "githubusercontent.com", "githubassets.com", "clarity.ms"],
    ["facebook.com", "facebook.net", "fbcdn.net", "fb.com", "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net",
      "messenger.com", "meta.com", "threads.net", "oculus.com"],
    ["amazon.com", "media-amazon.com", "ssl-images-amazon.com", "amazon-adsystem.com", "primevideo.com", "twitch.tv", "ttvnw.net",
      "jtvnw.net", "audible.com", "imdb.com", "a2z.com"],
    ["apple.com", "icloud.com", "cdn-apple.com", "mzstatic.com", "apple-cloudkit.com"],
    ["x.com", "twitter.com", "twimg.com", "t.co"],
    ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"],
    ["yahoo.com", "yimg.com", "aol.com"],
    ["salesforce.com", "force.com", "salesforceliveagent.com", "sfdcstatic.com"],
    ["shopify.com", "shopifycdn.com", "shopifysvc.com", "myshopify.com", "shop.app"],
    // A site's own static and API domains (the lab's real-site study, Dec 4 2026), and Piano under its older name.
    ["theguardian.com", "guardian.co.uk", "guim.co.uk"],
    ["target.com", "targetimg1.com"],
    ["foxnews.com", "foxbusiness.com", "foxweather.com", "fox.com", "foxsports.com", "strike.fox"],
    ["piano.io", "tinypass.com"],
    // OpenAI's app, API and static domains (the owner's telemetry, Dec 4 2026: openai.com assets on chatgpt.com pages).
    ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
  ];
  const ENTITY_OF = new Map(ENTITIES.flatMap((members, i) => members.map((domain) => [domain, i])));

  // Never learned. Bot and fraud checks, payments and sign-in must keep working; consent managers must load so the consent
  // module can store a rejection.
  const NEVER_LEARN = new Set([
    // bot and fraud checks
    "hcaptcha.com", "recaptcha.net", "cloudflare.com", "arkoselabs.com", "funcaptcha.com", "perimeterx.net", "px-cloud.net", "pxchk.net",
    "px-cdn.net", "captcha-delivery.com", "datadome.co", "kaptcha.com", "sardine.ai", "sift.com", "siftscience.com", "forter.com",
    "riskified.com", "kount.net", "iesnare.com", "iovation.com", "online-metrix.net", "signifyd.com", "fpjs.io", "fpcdn.io", "seon.io",
    "nethone.io", "incognia.com", "biocatch.com", "neuro-id.com", "socure.com", "cb-device-intelligence.com", "incapsula.com",
    "awswaf.com", "kasada.io", "hs-cdn.com", "friendlycaptcha.com", "geetest.com", "turnstile.com",
    // google.com serves reCAPTCHA (/recaptcha/, its _GRECAPTCHA cookie) and Google sign-in (accounts.google.com). Its
    // tracking paths (/pagead/, /ccm/collect, /rmkt/collect, /ads/ga-audiences) are on EasyPrivacy, so learning the
    // whole party would only take cookies from the captcha and the sign-in.
    "google.com",
    // payments
    "stripe.com", "stripe.network", "paypal.com", "paypalobjects.com", "braintreegateway.com", "braintree-api.com", "adyen.com",
    "adyenpayments.com", "squareup.com", "plaid.com", "affirm.com", "klarna.com", "klarnaservices.com", "afterpay.com", "checkout.com",
    "worldpay.com", "authorize.net", "venmo.com", "bolt.com", "link.com",
    // sign-in
    "okta.com", "oktacdn.com", "auth0.com", "onelogin.com", "duosecurity.com", "login.gov", "id.me", "clerk.com", "stytch.com",
    "descope.com", "withpersona.com", "magic.link", "privy.io",
    // consent managers
    "cookielaw.org", "onetrust.com", "cookiebot.com", "cookiebot.eu", "trustarc.com", "truste.com", "didomi.io", "privacy-center.org",
    "usercentrics.eu", "usercentrics.com", "consensu.org", "privacy-mgmt.com", "osano.com", "cookieyes.com", "termly.io",
    "ketchcdn.com", "ketchjs.com", "iubenda.com", "consentmanager.net", "cookie-script.com", "cookiefirst.com", "transcend.io",
    "trustcommander.net", "axept.io", "cookiehub.net", "civiccomputing.com",
  ]);

  const entityOf = (domain) => ENTITY_OF.has(domain) ? ENTITY_OF.get(domain) : null;
  const related = (a, b) => a === b || (entityOf(a) !== null && entityOf(a) === entityOf(b));
  const learnable = (party) => typeof party === "string" && party.includes(".") && !NEVER_LEARN.has(party);

  function entropy(value) {
    const counts = new Map();
    for (const ch of value) counts.set(ch, (counts.get(ch) || 0) + 1);
    let bits = 0;
    for (const n of counts.values()) { const p = n / value.length; bits -= p * Math.log2(p); }
    return bits;
  }

  /** True for a value that can single out a browser: long, mixed, high-entropy, and not a number, date, word or URL. */
  function identifierLike(value) {
    if (typeof value !== "string") return false;
    const v = value.trim();
    if (v.length < 10 || v.length > 400) return false;
    if (BROWSER_CONSTANT.some((re) => re.test(v))) return false;                     // the same for everyone on this browser
    if (FONT_SPEC.test(v) || FEATURE_LIST.test(v)) return false;                       // font and polyfill lists from the page
    if (/^\d{1,13}(\.\d+)?$/.test(v) || /^\d{4}-\d{2}-\d{2}/.test(v)) return false;   // counters, timestamps, dates
    if (/^[a-z]+(?:[-_ .][a-z]+)*$/i.test(v)) return false;                            // words and slugs
    if (/^(?:https?:|\/|[a-z]+:\/\/)/i.test(v) || /^[\w.-]+\.[a-z]{2,}$/i.test(v)) return false; // URLs, paths, host names
    if (/^(?:true|false|null|undefined|none)$/i.test(v)) return false;
    const classes = [/[0-9]/, /[a-z]/, /[A-Z]/].filter((re) => re.test(v)).length;
    if (classes < 2) return false;
    return entropy(v) >= 3.2;
  }

  /**
   * Whether one value, sent under the key `name` on `surface` ("query", "cookie" or "body"), follows this browser. When the
   * learned detector (core/id-model.js, trained on behaviour in learn/id_model.py) has a model, it decides; without one the
   * hand rules do (identifierLike and, for query and body keys, the NOT_IDS name list); `model` null forces the rules
   * (learn/idcrawl/crawl.mjs scores them as the baseline). Either way a browser constant, a cookie that records a choice
   * and a value under ID_FLOOR characters never count.
   */
  function identifies(value, name = "", surface = "query", model = idModel ? idModel.MODEL : null) {
    if (typeof value !== "string") return false;
    const v = value.trim();
    if (v.length < ID_FLOOR || v.length > 400 || BROWSER_CONSTANT.some((re) => re.test(v))) return false;
    if (surface === "cookie" && CHOICE_COOKIE.test(name)) return false;
    const verdict = model ? idModel.isIdentifier(v, name, surface, model) : null;
    if (verdict !== null) return verdict;
    return (surface === "cookie" || !NOT_IDS.test(name)) && identifierLike(v);
  }

  /** Identifier-like values from a query string (names that carry versions, sizes or page state are skipped).
   * Takes a URL string or an already parsed URL. */
  function queryIdentifiers(url) {
    let parsed = url;
    if (!(typeof URL !== "undefined" && url instanceof URL)) { try { parsed = new URL(url); } catch { return []; } }
    if (!parsed.search) return [];
    const out = [];
    for (const [name, value] of parsed.searchParams) {
      if (out.length >= MAX_VALUES) break;
      if (identifies(value, name, "query")) out.push(value);
    }
    return out;
  }

  /** True when a Cookie request header carries an identifier-like value under a name that is not a choice record. */
  function cookieIdentifies(header) {
    if (typeof header !== "string" || !header) return false;
    for (const pair of header.split(";").slice(0, 64)) {
      const eq = pair.indexOf("=");
      if (eq < 1) continue;
      const name = pair.slice(0, eq).trim(), value = pair.slice(eq + 1).trim();
      if (identifies(decodeURIComponentSafe(value), name, "cookie")) return true;
    }
    return false;
  }
  function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch { return s; } }

  /**
   * The same test against Chrome's cookie store (chrome.cookies.getAll for the party's registrable domain), so the
   * worker need not read every request's Cookie header. Counts only cookies Chrome sends in a third-party request:
   * SameSite=None (which Chrome requires to be Secure) and unpartitioned (a partitioned cookie is keyed to one top
   * site and cannot follow the user across sites).
   */
  function cookiesIdentify(cookies) {
    if (!Array.isArray(cookies)) return false;
    for (const c of cookies.slice(0, 200)) {
      if (!c || typeof c.name !== "string" || typeof c.value !== "string" || c.partitionKey) continue;
      if (c.sameSite !== "no_restriction" || !c.secure) continue;
      if (identifies(decodeURIComponentSafe(c.value), c.name, "cookie")) return true;
    }
    return false;
  }

  // FNV-1a, 32 bits: enough to match the same value across sites without keeping it.
  function hash(value) {
    let h = 0x811c9dc5;
    for (let i = 0; i < value.length; i++) { h ^= value.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    return (h >>> 0).toString(36);
  }

  function createState() { return {schema: 1, parties: {}, visits: {}}; }

  function validState(state) {
    if (!(state && typeof state === "object" && state.schema === 1 && state.parties && typeof state.parties === "object")) return createState();
    if (!state.visits || typeof state.visits !== "object" || Array.isArray(state.visits)) state.visits = {};
    return state;
  }

  // Local calendar day number of `now`: "two different days" means two of the user's days, not two UTC dates.
  const dayOf = (now) => Math.floor((now - new Date(now).getTimezoneOffset() * 60000) / DAY);

  /** True when `site` is one of the user's own sites: opened as the page itself on OWN_DAYS days within VISIT_DAYS. */
  function ownSite(state, site, now = Date.now()) {
    const days = state && state.visits && state.visits[site];
    if (!Array.isArray(days)) return false;
    const since = dayOf(now) - VISIT_DAYS;
    return days.filter((d) => Number.isInteger(d) && d > since).length >= OWN_DAYS;
  }

  /**
   * The user opened `site` as the page itself (a committed top-level navigation). Keeps the last OWN_DAYS distinct days
   * per site, for at most MAX_VISITS sites. Returns true when this visit makes it one of the user's own sites: its learned
   * evidence is dropped then (an undone party keeps its record) and the caller drops its tier decision.
   */
  function visit(state, site, now = Date.now()) {
    if (!state || typeof site !== "string" || !site.includes(".")) return false;
    if (!state.visits || typeof state.visits !== "object") state.visits = {};
    const before = ownSite(state, site, now), day = dayOf(now);
    let days = state.visits[site];
    if (!Array.isArray(days)) {
      if (Object.keys(state.visits).length >= MAX_VISITS) {
        const oldest = Object.entries(state.visits).sort((a, b) => Math.max(...a[1]) - Math.max(...b[1])).slice(0, Math.max(1, Math.floor(MAX_VISITS / 10)));
        for (const [name] of oldest) delete state.visits[name];
      }
      days = state.visits[site] = [];
    }
    if (!days.includes(day)) { days.push(day); days.sort((a, b) => b - a); days.length = Math.min(days.length, OWN_DAYS); }
    if (before || !ownSite(state, site, now)) return false;
    const p = state.parties[site];
    if (p && !p.undone) delete state.parties[site];
    return true;
  }

  function actionFor(party) {
    const share = party.total ? party.content / party.total : 0;
    return share > 0.1 ? "strip" : "block";
  }

  /**
   * Record one request. event: {site, party, type, cookie (bool), ids (identifier values), now}.
   * Returns the party name when this request makes it cross the threshold, else null. Mutates state.
   */
  function observe(state, {site, party, type, cookie = false, ids = [], now = Date.now()} = {}) {
    if (!site || !party || related(site, party) || !learnable(party) || ownSite(state, party, now)) return null;
    let p = state.parties[party];
    if (!p) {
      if (Object.keys(state.parties).length >= MAX_PARTIES) evict(state);
      p = state.parties[party] = {seen: now, total: 0, content: 0, sites: {}, ids: {}};
    }
    p.seen = now;
    p.total = Math.min(p.total + 1, 1e6);
    const content = CONTENT_TYPES.has(type) || (type === "image" && !ids.length);
    if (content) p.content = Math.min(p.content + 1, 1e6);
    if (p.undone) return null;
    const mark = (where, why) => {
      const known = p.sites[where];
      if (known || Object.keys(p.sites).length < MAX_SITES) {
        p.sites[where] = {at: now, why: [...new Set([...(known ? known.why : []), why])].sort()};
      }
    };
    let found = false;
    if (cookie) { mark(site, "cookie"); found = true; }
    // A value is an identifier only when it is not page content: a build hash on a shared script is the same everywhere.
    if (!content) {
      for (const value of ids.slice(0, MAX_VALUES)) {
        const key = hash(value);
        let list = p.ids[key];
        if (!list) {
          if (Object.keys(p.ids).length >= MAX_IDS) continue;
          list = p.ids[key] = [];
        }
        if (!list.includes(site) && list.length < MAX_ID_SITES) list.push(site);
        if (list.length >= 2) { for (const where of list) mark(where, "shared-id"); found = true; }  // every site that sent it
      }
    }
    if (!found) return null;
    if (!p.learnedAt && Object.keys(p.sites).length >= THRESHOLD) {
      p.learnedAt = now;
      p.action = actionFor(p);
      return party;
    }
    if (p.learnedAt && !p.undone) {
      const next = actionFor(p);
      // Only ever soften: a party first blocked that turns out to serve page content is downgraded to cookie stripping.
      if (p.action === "block" && next === "strip") { p.action = "strip"; return party; }
    }
    return null;
  }

  function evict(state) {
    const entries = Object.entries(state.parties).filter(([, p]) => !p.learnedAt && !p.undone);
    entries.sort((a, b) => a[1].seen - b[1].seen);
    for (const [name] of entries.slice(0, Math.max(1, Math.floor(MAX_PARTIES / 10)))) delete state.parties[name];
  }

  /** Drop unlearned parties not seen for STALE_DAYS. Returns the number removed. */
  function prune(state, now = Date.now()) {
    let removed = 0;
    for (const [name, p] of Object.entries(state.parties)) {
      // A party added to NEVER_LEARN after it was learned is forgotten too, learned or not.
      if (!learnable(name) || (!p.undone && ownSite(state, name, now)) || (!p.learnedAt && !p.undone && now - p.seen > STALE_DAYS * DAY)) {
        delete state.parties[name]; removed++;
      }
    }
    const since = dayOf(now) - VISIT_DAYS;
    for (const [site, days] of Object.entries(state.visits || {})) {
      const kept = Array.isArray(days) ? days.filter((d) => Number.isInteger(d) && d > since) : [];
      if (kept.length) state.visits[site] = kept; else delete state.visits[site];
    }
    return removed;
  }

  /** The user turned a learned party off. It is never learned again; its evidence is dropped. */
  function undo(state, party) {
    const p = state.parties[party];
    if (!p) return false;
    state.parties[party] = {seen: p.seen, total: p.total, content: p.content, sites: {}, ids: {}, undone: true};
    return true;
  }

  function learned(state, now = Date.now()) {
    return Object.entries(state.parties).filter(([party, p]) => p.learnedAt && !p.undone && (p.action === "block" || p.action === "strip") && learnable(party) && !ownSite(state, party, now))
      .map(([party, p]) => ({party, action: p.action, learnedAt: p.learnedAt,
        sites: Object.keys(p.sites).sort(), why: [...new Set(Object.values(p.sites).flatMap((s) => s.why))].sort()}))
      .sort((a, b) => a.party.localeCompare(b.party));
  }

  /**
   * DNR rules for the learned parties: one block rule and one cookie-stripping rule per company group, so requests between
   * a party and its own company's sites stay first party. Third-party requests only; never a top-level navigation.
   * `enforced` ([{subject, tier, off}] from core/tiers.js) says which parties act and how far: T1 strips cookies, T2 blocks
   * (only a party whose own action is block), and `off` lists sites where it was lifted after breakage. Without it every
   * learned party acts at its own action.
   */
  function compile(state, {firstId, priority, enforced = null, now = Date.now()}) {
    if (!Number.isSafeInteger(firstId) || !Number.isSafeInteger(priority)) throw new Error("learner rules need an id and a priority");
    const acting = enforced
      ? enforced.filter((e) => { const p = state.parties[e.subject]; return p && p.learnedAt && !p.undone && learnable(e.subject) && !ownSite(state, e.subject, now); })
        .map((e) => ({party: e.subject, action: e.tier === "T2" && state.parties[e.subject].action === "block" ? "block" : "strip", off: e.off || []}))
      : learned(state, now).map(({party, action}) => ({party, action, off: []}));
    const groups = new Map();
    for (const {party, action, off} of acting) {
      const entity = entityOf(party);
      const key = `${action}:${entity === null ? "-" : entity}:${[...off].sort().join(",")}`;
      if (!groups.has(key)) groups.set(key, {action, entity, off: [...off].sort(), domains: []});
      groups.get(key).domains.push(party);
    }
    const rules = [];
    let id = firstId;
    for (const key of [...groups.keys()].sort()) {
      const {action, entity, off, domains} = groups.get(key);
      const condition = {requestDomains: domains.sort(), domainType: "thirdParty", resourceTypes: [...SUBRESOURCE_TYPES]};
      if (entity !== null) condition.excludedInitiatorDomains = [...ENTITIES[entity]].sort();
      if (off.length) condition.excludedTopDomains = off;
      rules.push(action === "block"
        ? {id: id++, priority, action: {type: "block"}, condition}
        : {id: id++, priority, action: {type: "modifyHeaders", requestHeaders: [{header: "cookie", operation: "remove"}],
          responseHeaders: [{header: "set-cookie", operation: "remove"}]}, condition});
    }
    return rules;
  }

  const api = {THRESHOLD, OWN_DAYS, VISIT_DAYS, NEVER_LEARN, ENTITIES, SUBRESOURCE_TYPES, createState, validState, identifierLike, identifies, queryIdentifiers, cookieIdentifies,
    cookiesIdentify, hash, related, learnable, ownSite, visit, observe, prune, undo, learned, compile};
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGLearner = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
