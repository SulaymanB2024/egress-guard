/* Learned link decorations (PURL, Munir et al., USENIX Security 2024, reduced to what an extension sees). Pure.
 *
 * A link decoration is a query parameter a site adds to links so the next site can recognise the visitor: an email
 * subscriber id, an analytics linker value, an affiliate click id that is really a person. The built-in parameter
 * policy (core/params.js) strips the ones someone already named. This module finds the rest from page navigations:
 * a parameter is a decoration when it carries a per-user identifier across sites, by either test:
 *   same-value  the same identifier-like value arrives on navigations to two different destination sites (a page's own
 *               id cannot be the same on two unrelated sites; a person's id can);
 *   flows       the value that arrived in the address is then sent to a third party from that page (the page handed it to
 *               a tracker).
 * A parameter is learned once it shows either on THRESHOLD destination sites. Values are kept only as 32-bit hashes.
 *
 * Never learned: names the parameter policy keeps (unsubscribe tokens, OAuth, sessions: core/params.js KEPT), names it
 * already strips, one-character names, names that run sign-in, payments, password resets and redirects (FUNCTIONAL),
 * and navigations into sign-in or payment providers. Learned names are compiled into DNR queryTransform.removeParams
 * rules shaped like the static parameter rules (core/dnr.js compileParams), never regex; they start in shadow
 * (core/tiers.js) and stop at T1. */
(function (root) {
  "use strict";

  const isNode = typeof module !== "undefined" && module.exports;
  const learner = isNode ? require("./learner.js") : root.EGLearner;
  const params = isNode ? require("./params.js") : root.EGParams;
  const hosts = isNode ? require("./hosts.js") : root.EGHosts;

  const THRESHOLD = 3;
  const MAX_NAMES = 400, MAX_SITES = 12, MAX_VALUES = 32, MAX_VALUE_SITES = 4, MAX_PER_URL = 16, MAX_RULE_NAMES = 200;
  const STALE_DAYS = 30, DAY = 86400000;
  const NAME = /^[A-Za-z0-9_.~!$'()*+\[\]:@-]{2,64}$/;
  // Parameters a page or a sign-in flow needs, whatever their values look like.
  const FUNCTIONAL = new Set(["code", "state", "nonce", "token", "id_token", "access_token", "refresh_token", "session_state", "samlresponse",
    "samlrequest", "relaystate", "ticket", "oobcode", "apikey", "api_key", "key", "sig", "signature", "hmac", "hash", "auth", "authuser",
    "session", "sessionid", "session_id", "sid", "csrf", "csrf_token", "xsrf", "otp", "reset", "reset_token", "verify", "verification",
    "confirmation_token", "invite", "invitation", "redirect", "redirect_uri", "redirect_url", "return", "returnto", "return_to", "returnurl",
    "next", "continue", "continueurl", "url", "u", "dest", "destination", "target", "q", "query", "search", "s", "id", "p", "page",
    "v", "ver", "version", "lang", "locale", "hl", "ref", "sku", "item", "product", "variant", "cart", "order", "orderid", "payment",
    "payment_intent", "payment_intent_client_secret", "setup_intent", "client_secret", "checkout", "invoice", "amount", "currency",
    "t", "ts", "time", "timestamp", "date", "w", "h", "width", "height", "format", "size", "file", "path", "doc", "docid", "share",
    "list", "index", "start", "offset", "limit", "sort", "filter", "tab", "view", "mode", "theme", "client_id", "clientid", "scope",
    "response_type", "response_mode", "prompt", "login_hint", "domain_hint", "acr_values", "code_challenge", "code_verifier", "jwt"]);
  const KEPT = new Set((params ? params.KEPT : []).map((n) => n.toLowerCase()));
  const STRIPPED = new Set((params ? [...params.GLOBAL, ...params.SCOPED.flatMap((s) => s.params)] : []).map((n) => n.toLowerCase()));

  function eligibleName(name) {
    if (typeof name !== "string" || !NAME.test(name)) return false;
    const lower = name.toLowerCase();
    return !Object.prototype.hasOwnProperty.call(Object.prototype, name) && !FUNCTIONAL.has(lower) && !KEPT.has(lower) && !STRIPPED.has(lower);
  }

  function createState() { return {schema: 1, names: {}}; }
  function validState(state) {
    return state && typeof state === "object" && state.schema === 1 && state.names && typeof state.names === "object" ? state : createState();
  }

  function entry(state, name, now) {
    let n = state.names[name];
    if (!n) {
      if (Object.keys(state.names).length >= MAX_NAMES) evict(state);
      n = state.names[name] = {seen: now, sites: {}, values: {}};
    }
    n.seen = now;
    return n;
  }
  function mark(n, site, why, now) {
    const known = n.sites[site];
    if (known || Object.keys(n.sites).length < MAX_SITES) n.sites[site] = {at: now, why: [...new Set([...(known ? known.why : []), why])].sort()};
  }
  function check(state, name, n, now) {
    if (!n.learnedAt && !n.undone && Object.keys(n.sites).length >= THRESHOLD) { n.learnedAt = now; return name; }
    return null;
  }

  /**
   * Candidate decorations in a navigation's address: [{name, value, key (hash)}] for eligible names whose value looks
   * like an identifier. `url` is a URL object or string.
   */
  function candidates(url) {
    let parsed = url;
    if (!(typeof URL !== "undefined" && url instanceof URL)) { try { parsed = new URL(url); } catch { return []; } }
    if (!parsed.search) return [];
    const out = [];
    for (const [name, value] of parsed.searchParams) {
      if (out.length >= MAX_PER_URL) break;
      if (eligibleName(name) && learner.identifierLike(value)) out.push({name, value, key: learner.hash(value)});
    }
    return out;
  }

  /**
   * A page navigation to destination site `to` from site `from` (null when it came from outside the browser, as an
   * email link does). Same-site navigations carry page state, not decorations, and are ignored. Returns the names this
   * navigation made cross the threshold.
   */
  function observeNavigation(state, {from = null, to, found, now = Date.now()}) {
    if (!to || (from && learner.related(from, to)) || !learner.learnable(to)) return [];
    const learnedNow = [];
    for (const {name, key} of found) {
      const n = entry(state, name, now);
      if (n.undone) continue;
      let list = n.values[key];
      if (!list) {
        if (Object.keys(n.values).length >= MAX_VALUES) continue;
        list = n.values[key] = [];
      }
      if (!list.includes(to) && list.length < MAX_VALUE_SITES) list.push(to);
      if (list.length >= 2) for (const where of list) mark(n, where, "same-value", now);
      const hit = check(state, name, n, now);
      if (hit) learnedNow.push(hit);
    }
    return learnedNow;
  }

  /** The value of decoration `name` that arrived on `site` was sent on to a third party from that page. */
  function observeFlow(state, {site, name, now = Date.now()}) {
    if (!site || !eligibleName(name)) return null;
    const n = entry(state, name, now);
    if (n.undone) return null;
    mark(n, site, "flows", now);
    return check(state, name, n, now);
  }

  /** A browser-observed cross-site navigation carried the source site's own stored identifier.
   * Values may differ at each publisher; independent destination sites still establish the same decoration name. */
  function observeStoredNavigation(state, {from, to, found, now = Date.now()}) {
    if (!from || !to || learner.related(from, to) || !learner.learnable(from) || !learner.learnable(to)) return [];
    const learnedNow = [];
    for (const {name, value} of found.slice(0, MAX_PER_URL)) {
      if (!eligibleName(name) || !learner.identifies(value, name, "query")) continue;
      const n = entry(state, name, now);
      if (n.undone) continue;
      const sources = Array.isArray(n.sources) ? n.sources : (n.sources = []);
      if (!sources.includes(from) && sources.length < MAX_SITES) sources.push(from);
      mark(n, to, "stored-id", now);
      const hit = check(state, name, n, now);
      if (hit) {
        // Cookie corroboration describes an outward flow from these particular
        // publishers. Preserve other source sites and internal navigation.
        n.sourceScope = [...sources].sort();
        learnedNow.push(hit);
      }
    }
    return learnedNow;
  }

  function undo(state, name) {
    const n = state.names[name];
    if (!n) return false;
    state.names[name] = {seen: n.seen, sites: {}, values: {}, undone: true};
    return true;
  }

  function learned(state) {
    return Object.entries(state.names).filter(([, n]) => n.learnedAt && !n.undone)
      .map(([name, n]) => ({name, learnedAt: n.learnedAt, sites: Object.keys(n.sites).sort(),
        why: [...new Set(Object.values(n.sites).flatMap((s) => s.why))].sort()}))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  function evict(state) {
    const entries = Object.entries(state.names).filter(([, n]) => !n.learnedAt && !n.undone).sort((a, b) => a[1].seen - b[1].seen);
    for (const [name] of entries.slice(0, Math.max(1, Math.floor(MAX_NAMES / 10)))) delete state.names[name];
  }
  function prune(state, now = Date.now()) {
    let removed = 0;
    for (const [name, n] of Object.entries(state.names)) {
      if (!n.learnedAt && !n.undone && now - n.seen > STALE_DAYS * DAY) { delete state.names[name]; removed++; }
    }
    return removed;
  }

  /**
   * DNR rules removing the enforced decorations from page navigations, merged with the parameter policy: the same shape
   * as core/dnr.js compileParams (one "?name=" and one "&name=" urlFilter per name, GET main frames, the policy's
   * excluded hosts), and every rule removes the policy's global names as well, so whichever rule wins the race leaves a
   * clean address. Sites where a decoration was lifted after breakage keep it (excludedRequestDomains).
   * enforced: [{subject (name), off: [sites]}].
   */
  function compile(enforced, {firstId, priority, state = null, globalNames = params ? params.GLOBAL.filter((n) => !params.KEPT.includes(n)) : [],
    excludedHosts = params ? params.EXCLUDED_HOSTS : []}) {
    if (!Number.isSafeInteger(firstId) || !Number.isSafeInteger(priority)) throw new Error("decoration rules need an id and a priority");
    const chosen = enforced.filter((e) => eligibleName(e.subject)).slice(0, MAX_RULE_NAMES).map((e) => {
      const stored = state?.names[e.subject]?.sourceScope;
      return {...e, sourceScope: Array.isArray(stored) ? stored.filter((site) => hosts && hosts.siteOf(site) === site && hosts.canScopeSite(site)).slice(0, MAX_SITES) : null};
    }).filter((e) => e.sourceScope === null || e.sourceScope.length);
    if (!chosen.length) return [];
    // A name lifted on some site is removed only by its own rules, which skip that site; every other rule removes the
    // global names and the names that are lifted nowhere.
    const common = chosen.filter((e) => !(e.off || []).length && e.sourceScope === null).map((e) => e.subject);
    const actionFor = (name) => ({type: "redirect", redirect: {transform: {queryTransform: {removeParams: [...new Set([...globalNames, ...common, name])]}}}});
    const rules = [];
    let id = firstId;
    for (const {subject, off = [], sourceScope} of chosen) {
      const action = actionFor(subject);
      const excludedRequestDomains = [...new Set([...excludedHosts, ...off])].sort();
      const sourceExclusions = sourceScope ? [...new Set(sourceScope.flatMap(hosts.scopeExclusions))].sort() : [];
      for (const sep of ["?", "&"]) {
        rules.push({id: id++, priority, action, condition: {urlFilter: `${sep}${subject}=`, isUrlFilterCaseSensitive: true,
          resourceTypes: ["main_frame"], requestMethods: ["get"], ...(excludedRequestDomains.length ? {excludedRequestDomains} : {}),
          ...(sourceScope ? {domainType: "thirdParty", initiatorDomains: sourceScope, ...(sourceExclusions.length ? {excludedInitiatorDomains: sourceExclusions} : {})} : {})}});
      }
    }
    return rules;
  }

  const api = Object.freeze({THRESHOLD, FUNCTIONAL, eligibleName, createState, validState, candidates, observeNavigation, observeFlow, observeStoredNavigation,
    undo, learned, prune, compile});
  if (isNode) module.exports = api;
  else root.EGDecorations = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
