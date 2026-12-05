/* Consumer contract for the LOCAL learned-cosmetic feed. Empty, shadow-only,
 * malformed, disabled or unqualified feeds return no rules. Integration must
 * additionally call EGAdModelDOM.authorize on each match before a reversible
 * cosmetic hide, and on revalidation. No page-wide CSS is returned. */
(function (root) {
  "use strict";
  const MAX_SITES = 256, MAX_PER_SITE = 16;
  // A deliberately small selector language: tag-qualified literal ID, class or
  // stable data attribute. No escapes, regex, unions, pseudo-classes or traversal.
  // Rotating identities may be discovered in shadow; without a stable anchor,
  // do not publish a rule. A selector by itself is not proof of an ad.
  const TOKEN = "[A-Za-z][A-Za-z0-9_-]{2,63}";
  const grammar = new RegExp(`^(?:div|section|aside|li|figure|td)(?:[.#]${TOKEN}|\\[(?:data-ad-slot|data-ad-unit|data-testid|data-component|data-type)="${TOKEN}"\\])$`);
  const host = s => typeof s === "string" && s.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s);
  const goodToken = v => typeof v === "string" && new RegExp(`^${TOKEN}$`).test(v) && !/\d{5}|[a-f0-9]{12,}/i.test(v);
  function validSelector(s) {
    if (typeof s !== "string" || !grammar.test(s)) return false;
    return goodToken(s.match(/[.#]([A-Za-z][\w-]+)$|="([A-Za-z][\w-]+)"\]$/)?.slice(1).find(Boolean));
  }
  function date(s) { return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && Number.isFinite(Date.parse(`${s}T00:00:00Z`)) && new Date(`${s}T00:00:00Z`).toISOString().slice(0, 10) === s; }
  const validCount = (n, min) => Number.isSafeInteger(n) && n >= min;
  function validQualification(q) {
    // 59/59 independently reviewed positives, from at least three held-out
    // sites, is the minimum candidate-level one-sided 95% lower bound of .95.
    // We do not treat that bound as site-independent. Unknowns or weak labels
    // never qualify the model. The publisher computes these from the holdout.
    return q?.provenance === "human-reviewed-public-holdout" && validCount(q.sites, 3) && validCount(q.positives, 59) && q.falsePositives === 0 && q.unknown === 0;
  }
  function validRule(r, now = Date.now()) {
    return r?.tier === "T1" && r.guard === "paid-shell-v1" && /^adlearn-[a-f0-9]{24}$/.test(r.id || "") && validSelector(r.selector) &&
      r.evidence?.reviewed === true && validCount(r.evidence.days, 8) && validCount(r.evidence.matches, r.evidence.days) && date(r.evidence.first) && date(r.evidence.last) &&
      Date.parse(r.evidence.last) - Date.parse(r.evidence.first) >= 7 * 86400000 &&
      r.evidence.days === 1 + (Date.parse(r.evidence.last) - Date.parse(r.evidence.first))/86400000 &&
      now - Date.parse(r.evidence.last) <= 4 * 86400000 && Date.parse(r.evidence.last) <= now + 86400000;
  }
  function forHost(feed, hostname, {learning = false, cosmetic = false, paused = false, off = true, allowedIds = [], now = Date.now()} = {}) {
    if (learning !== true || cosmetic !== true || paused !== false || off !== false || !Array.isArray(allowedIds) || !host(hostname) || feed?.schema !== 1 || !validQualification(feed.qualification) || !feed.sites || typeof feed.sites !== "object" || Array.isArray(feed.sites) || Object.keys(feed.sites).length > MAX_SITES ||
        !Object.hasOwn(feed.sites, hostname)) return [];
    const list = feed.sites[hostname];
    if (!Array.isArray(list) || list.length > MAX_PER_SITE || !list.every(r => validRule(r, now)) || new Set(list.map(r => r.id)).size !== list.length) return [];
    const allowed = new Set(allowedIds);
    return list.filter(r => !allowed.has(r.id)).map(r => ({id: r.id, selector: r.selector, kind: "cosmetic", source: "learned", guard: r.guard}));
  }
  const api = Object.freeze({MAX_SITES, MAX_PER_SITE, host, goodToken, validSelector, validQualification, validRule, forHost});
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.EGAdModelFeed = api;
})(globalThis);
