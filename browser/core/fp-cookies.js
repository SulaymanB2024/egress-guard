/* First-party tracking cookies (CookieGraph-lite; Munir et al., ACM CCS 2023, reduced to what an extension sees). Pure.
 *
 * Third-party cookies are easy to spot; trackers moved to cookies stored on the site's own domain by their script
 * (Google Analytics' _ga, Meta's _fbp) and read back on every visit, then sent to the tracker in request addresses.
 * core/cookies.js removes the ones someone already named. This module finds the rest: a cookie that
 *   - lives on the top site's own domain and is readable by scripts (not HttpOnly, so a script may have set it), and
 *   - whose value, or the identifier inside it, then leaves in a request to a third party from that site,
 * on THRESHOLD different sites under the same name and to the same third party, is a tracker's first-party cookie: the
 * sites differ, so the code that sets it is the shared third-party script. Chrome's cookie API does not say which
 * script set a cookie; the shared name and recipient across unrelated sites stand in for CookieGraph's script graph.
 *
 * Action (core/tiers.js, ceiling T1, never blocked): once enforced, the cookie is deleted whenever it is set, as
 * core/cookies.js does; the script gets a fresh, unlinked value on every page. Opt-out and consent records are never
 * touched. Values are compared as 32-bit hashes and never stored. */
(function (root) {
  "use strict";

  const isNode = typeof module !== "undefined" && module.exports;
  const learner = isNode ? require("./learner.js") : root.EGLearner;
  const cookies = isNode ? require("./cookies.js") : root.EGCookies;

  const THRESHOLD = 3;
  const MAX_NAMES = 600, MAX_SITES = 12, MAX_TOKENS_PER_SITE = 96, MAX_MEMORY_SITES = 300, MAX_VALUES = 16;
  const STALE_DAYS = 30, DAY = 86400000;
  const NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
  const CHOICE = /opt-?out|optout|opt_out|consent|gdpr|ccpa|usprivacy|donottrack|do_not_track|euconsent|optanon|cookieyes|cookielaw/i;

  function decode(value) { try { return decodeURIComponent(value); } catch { return value; } }

  /** Pieces of a cookie value that could identify someone: the value, the id inside "GA1.1.<id>"-style values, long tokens. */
  function tokens(value) {
    if (typeof value !== "string") return [];
    const v = decode(value).trim();
    if (v.length < 8 || v.length > 600) return [];
    const out = new Set();
    const strong = (t) => t.length >= 16 || learner.identifierLike(t);
    if (strong(v)) out.add(v);
    const dots = v.split(".");
    if (dots.length >= 3) { const tail = dots.slice(-2).join("."); if (tail.length >= 12 && strong(tail)) out.add(tail); }
    for (const t of v.split(/[.|:,;&=\s]+/)) if (t.length >= 10 && learner.identifierLike(t)) out.add(t);
    return [...out].slice(0, 6);
  }

  /** Query values of a request address that are long enough to carry an identifier (hashed by the caller). */
  function queryValues(url) {
    let parsed = url;
    if (!(typeof URL !== "undefined" && url instanceof URL)) { try { parsed = new URL(url); } catch { return []; } }
    if (!parsed.search) return [];
    const out = [];
    for (const [, value] of parsed.searchParams) {
      if (out.length >= MAX_VALUES) break;
      if (value.length >= 8 && value.length <= 600) out.push(value);
    }
    return out;
  }

  /** In-memory index of the script-readable cookie tokens on each site: site -> Map(hash -> cookie name). */
  function createMemory() { return new Map(); }

  /** A cookie on `site` (its own registrable domain). Returns true when it was indexed. */
  function noteCookie(memory, {site, name, value, domain = site, httpOnly = false}) {
    if (!site || typeof name !== "string" || !NAME.test(name) || httpOnly || CHOICE.test(name)) return false;
    // Already handled by name (core/cookies.js): nothing to learn.
    if (cookies && cookies.classify(name, domain)) return false;
    const found = tokens(value);
    if (!found.length) return false;
    let index = memory.get(site);
    if (!index) {
      if (memory.size >= MAX_MEMORY_SITES) memory.delete(memory.keys().next().value);
      index = new Map();
      memory.set(site, index);
    }
    for (const t of found) {
      if (index.size >= MAX_TOKENS_PER_SITE) index.delete(index.keys().next().value);
      index.set(learner.hash(t), name);
    }
    return true;
  }

  /** Names of indexed first-party cookies on `site` whose values appear among `values` (a third-party request's query). */
  function matches(memory, site, values) {
    const index = memory.get(site);
    if (!index || !values.length) return [];
    const names = new Set();
    for (const v of values) { const name = index.get(learner.hash(decode(v))); if (name) names.add(name); }
    return [...names];
  }

  function createState() { return {schema: 1, names: {}}; }
  function validState(state) {
    return state && typeof state === "object" && state.schema === 1 && state.names && typeof state.names === "object" ? state : createState();
  }

  /**
   * The value of first-party cookie `name` on `site` left in a request to third party `party`. Returns the decision
   * subject when this makes the name cross the threshold, else null. The subject is the cookie name.
   */
  function observeFlow(state, {site, name, party, now = Date.now()}) {
    if (!site || !party || learner.related(site, party) || !learner.learnable(party) || !NAME.test(name)) return null;
    let n = state.names[name];
    if (!n) {
      if (Object.keys(state.names).length >= MAX_NAMES) evict(state);
      n = state.names[name] = {seen: now, sites: {}, parties: {}};
    }
    n.seen = now;
    if (n.undone) return null;
    if (n.sites[site] || Object.keys(n.sites).length < MAX_SITES) n.sites[site] = {at: now, to: party};
    n.parties[party] = Math.min((n.parties[party] || 0) + 1, 1e6);
    // The same name sent to the same third party from THRESHOLD different sites.
    const bySameParty = Object.values(n.sites).filter((s) => s.to === party).length;
    if (!n.learnedAt && bySameParty >= THRESHOLD) { n.learnedAt = now; n.party = party; return name; }
    return null;
  }

  function undo(state, name) {
    const n = state.names[name];
    if (!n) return false;
    state.names[name] = {seen: n.seen, sites: {}, parties: {}, undone: true};
    return true;
  }

  function learned(state) {
    return Object.entries(state.names).filter(([, n]) => n.learnedAt && !n.undone)
      .map(([name, n]) => ({name, party: n.party, learnedAt: n.learnedAt, sites: Object.keys(n.sites).sort()}))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  /** Is a cookie being set a learned tracking cookie for decision `subject`? Not on the recipient's own domain. */
  function applies(state, {name, site, httpOnly = false}) {
    const n = state.names[name];
    if (!n || !n.learnedAt || n.undone || httpOnly || CHOICE.test(name)) return false;
    return !(n.party && learner.related(site, n.party));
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

  const api = Object.freeze({THRESHOLD, tokens, queryValues, createMemory, noteCookie, matches, createState, validState, observeFlow, undo,
    learned, applies, prune});
  if (isNode) module.exports = api;
  else root.EGFpCookies = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
