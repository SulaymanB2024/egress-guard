/* Shadow, promote, demote: when a learned decision may act. Pure: no browser APIs.
 *
 * Nothing learned acts on its own say-so (docs/learning-system.md). Every learned decision (a tracking party, a link
 * decoration, a first-party tracking cookie, a URL the offline classifier flagged) starts in shadow:
 *   T0  shadow   logged and counted where it would fire; nothing changes for the page.
 *   T1  strip    cookies or parameters removed (the party loses its cookies, the decoration is cut from the address,
 *                the cookie is deleted when a script sets it).
 *   T2  block    third-party subresource requests blocked. Never a page navigation.
 * A decision moves up one tier after PROMOTE_DAYS at its tier with no breakage signal on any site where it fired, and
 * only if it fired at least once in that time (an untested decision earns nothing). Each has a ceiling: a party pages load
 * scripts or styles from, a link decoration and a first-party cookie stop at T1; only a party that receives nothing but
 * beacons and pixels, and a classifier URL, can reach T2.
 *
 * Breakage signals (the user allows or undoes something, pauses or relaxes a site, or adds a timed exception within 10
 * minutes of a block, or reloads within 5 seconds of one) count against every decision that fired on that site
 * recently. One lifts the decision on that site at once and restarts its clock; a second within DEMOTE_DAYS (on another
 * site, or the same site more than SAME_INCIDENT later) demotes it everywhere: back to shadow, never promoted again.
 * Undo (the user's Allow on a learned decision) drops it for good.
 *
 * Stored per decision: its tier and ceiling, when it entered the tier, the last time it fired on each of up to
 * MAX_SITES sites, its breakage signals and the sites it is lifted on. No addresses, no values. */
(function (root) {
  "use strict";

  const DAY = 86400000;
  const PROMOTE_DAYS = 7, DEMOTE_DAYS = 7;
  const SAME_INCIDENT = 10 * 60000;   // signals on one site within this window are one incident
  const RECENT = 10 * 60000;          // a site signal implicates decisions that fired there this recently
  const MAX_DECISIONS = 4000, MAX_SITES = 24, MAX_OFF = 64, MAX_BROKE = 16;
  const STALE_DAYS = 90;              // shadow decisions that never fire again are forgotten
  const TIERS = Object.freeze(["T0", "T1", "T2"]);
  const KINDS = Object.freeze(["party", "param", "cookie", "url", "collector", "collector-body"]);
  const rank = (tier) => TIERS.indexOf(tier);

  function createState() { return {schema: 1, decisions: {}}; }

  function validState(state) {
    if (!state || typeof state !== "object" || state.schema !== 1 || !state.decisions || typeof state.decisions !== "object") return createState();
    for (const [key, d] of Object.entries(state.decisions)) {
      if (!d || !KINDS.includes(d.kind) || rank(d.tier) < 0 || rank(d.max) < 0 || !Number.isFinite(d.since)) delete state.decisions[key];
    }
    return state;
  }

  const keyOf = (kind, subject) => `${kind}:${subject}`;

  /** Record a newly learned decision in shadow; an existing one keeps its tier (its ceiling may only come down). */
  function propose(state, {kind, subject, max = "T1", now = Date.now()}) {
    if (!KINDS.includes(kind) || typeof subject !== "string" || !subject || rank(max) < 1 || kind === "collector-body" && max !== "T2") return null;
    const key = keyOf(kind, subject);
    let d = state.decisions[key];
    if (!d) {
      if (Object.keys(state.decisions).length >= MAX_DECISIONS) evict(state, now);
      d = state.decisions[key] = {kind, subject, tier: "T0", max, since: now, created: now, fired: {}, hits: {}, broke: [], off: []};
      return d;
    }
    if (rank(max) < rank(d.max)) {
      d.max = max;
      if (rank(d.tier) > rank(max)) { d.tier = max; d.since = now; }
    }
    return d;
  }

  /** The tier a decision acts at on `site`: its own tier, or shadow where it was lifted, demoted or undone. */
  function tierOn(d, site) {
    if (!d || d.undone || d.demoted) return "T0";
    return site && d.off.includes(site) ? "T0" : d.tier;
  }

  /**
   * The decision would act (shadow) or acted on `site`. Returns the tier it acts at there, or null for an unknown or
   * undone decision. Counts per tier; remembers the site for breakage attribution.
   */
  function fire(state, key, site, now = Date.now()) {
    const d = state.decisions[key];
    if (!d || d.undone) return null;
    const tier = tierOn(d, site);
    d.hits[tier] = Math.min((d.hits[tier] || 0) + 1, 1e9);
    d.last = now;
    if (site) {
      if (!(site in d.fired) && Object.keys(d.fired).length >= MAX_SITES) {
        const oldest = Object.entries(d.fired).sort((a, b) => a[1] - b[1])[0];
        delete d.fired[oldest[0]];
      }
      d.fired[site] = now;
    }
    return tier;
  }

  /**
   * Move every decision that earned it up one tier. A decision earns it after PROMOTE_DAYS at its tier, having fired at
   * least once since, with no breakage since (a breakage signal restarts the clock). Returns the changes.
   */
  function tick(state, now = Date.now()) {
    const changes = [];
    for (const [key, d] of Object.entries(state.decisions)) {
      if (d.undone || d.demoted || rank(d.tier) >= rank(d.max)) continue;
      // Native rules cannot strip a body field. Whole-report blocking requires two clean shadow weeks.
      const bodyOnly = d.kind === "collector-body";
      if (now - d.since < (bodyOnly ? 2 : 1) * PROMOTE_DAYS * DAY) continue;
      if (!Object.values(d.fired).some((at) => at >= d.since)) continue;
      if (bodyOnly && !Object.values(d.fired).some((at) => at >= d.since + PROMOTE_DAYS * DAY)) continue;
      if (d.broke.some((b) => b.at >= d.since)) continue;
      const from = d.tier;
      d.tier = bodyOnly ? "T2" : TIERS[rank(d.tier) + 1];
      d.since = now;
      changes.push({key, kind: d.kind, subject: d.subject, action: "promote", from, to: d.tier});
    }
    return changes;
  }

  /**
   * A breakage signal on `site`. Implicates the decisions in `keys`, or else every decision that fired on that site
   * within RECENT. Returns the changes: "site" (lifted on that site) or "demote" (back to shadow everywhere).
   */
  function breakage(state, {site, now = Date.now(), keys = null, signal = null}) {
    if (!site) return [];
    const changes = [];
    const implicated = keys ? keys.filter((k) => state.decisions[k]) : Object.keys(state.decisions).filter((k) => {
      const at = state.decisions[k].fired[site];
      return Number.isFinite(at) && now - at <= RECENT;
    });
    for (const key of implicated) {
      const d = state.decisions[key];
      if (d.undone) continue;
      if (d.broke.some((b) => b.site === site && now - b.at < SAME_INCIDENT)) continue;
      d.broke.push({site, at: now, ...(signal ? {signal} : {})});
      if (d.broke.length > MAX_BROKE) d.broke.splice(0, d.broke.length - MAX_BROKE);
      d.since = now;
      if (!d.off.includes(site) && d.off.length < MAX_OFF) d.off.push(site);
      const recent = d.broke.filter((b) => now - b.at <= DEMOTE_DAYS * DAY).length;
      if (recent >= 2 && !d.demoted) {
        d.demoted = now;
        const from = d.tier;
        d.tier = "T0";
        changes.push({key, kind: d.kind, subject: d.subject, action: "demote", from, to: "T0", site});
      } else {
        changes.push({key, kind: d.kind, subject: d.subject, action: "site", site, tier: d.tier});
      }
    }
    return changes;
  }

  /** The user's Allow: the decision never acts again and is never proposed again. */
  function undo(state, key, now = Date.now()) {
    const d = state.decisions[key];
    if (!d) return false;
    state.decisions[key] = {kind: d.kind, subject: d.subject, tier: "T0", max: d.max, since: now, created: d.created, fired: {}, hits: {}, broke: [], off: [], undone: now};
    return true;
  }

  const isUndone = (state, key) => Boolean(state.decisions[key] && state.decisions[key].undone);
  const get = (state, key) => state.decisions[key] || null;

  /** Decisions of `kind` acting at T1 or above somewhere: {subject, tier, off (sites where they are lifted)}. */
  function enforced(state, kind) {
    return Object.values(state.decisions)
      .filter((d) => d.kind === kind && !d.undone && !d.demoted && rank(d.tier) >= 1)
      .map((d) => ({subject: d.subject, tier: d.tier, off: [...d.off].sort()}))
      .sort((a, b) => a.subject.localeCompare(b.subject));
  }

  /** Plain counts for the popup: shadow (watching), active (acting), demoted (stopped after breakage), undone (allowed). */
  function counts(state) {
    const out = {shadow: 0, active: 0, demoted: 0, undone: 0, byKind: {}};
    for (const d of Object.values(state.decisions)) {
      const bucket = d.undone ? "undone" : d.demoted ? "demoted" : d.tier === "T0" ? "shadow" : "active";
      out[bucket]++;
      const k = out.byKind[d.kind] || (out.byKind[d.kind] = {shadow: 0, active: 0, demoted: 0, undone: 0});
      k[bucket]++;
    }
    return out;
  }

  function evict(state, now) {
    const shadow = Object.entries(state.decisions).filter(([, d]) => d.tier === "T0" && !d.undone && !d.demoted);
    shadow.sort((a, b) => (a[1].last || a[1].created) - (b[1].last || b[1].created));
    for (const [key] of shadow.slice(0, Math.max(1, Math.floor(MAX_DECISIONS / 10)))) delete state.decisions[key];
    prune(state, now);
  }

  /** Forget shadow decisions that have not fired for STALE_DAYS. Returns the number removed. */
  function prune(state, now = Date.now()) {
    let removed = 0;
    for (const [key, d] of Object.entries(state.decisions)) {
      if (d.tier === "T0" && !d.undone && !d.demoted && now - (d.last || d.created) > STALE_DAYS * DAY) { delete state.decisions[key]; removed++; }
    }
    return removed;
  }

  /** Move every timestamp `ms` into the past, as if that much time had gone by (the real-Chrome check's week). */
  function age(state, ms) {
    for (const d of Object.values(state.decisions)) {
      for (const k of ["since", "created", "last", "demoted", "undone"]) if (Number.isFinite(d[k])) d[k] -= ms;
      for (const site of Object.keys(d.fired)) d.fired[site] -= ms;
      for (const b of d.broke) b.at -= ms;
    }
    return state;
  }

  const api = Object.freeze({DAY, age, PROMOTE_DAYS, DEMOTE_DAYS, RECENT, SAME_INCIDENT, TIERS, KINDS, createState, validState, keyOf, propose,
    tierOn, fire, tick, breakage, undo, isUndone, get, enforced, counts, prune, rank});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGTiers = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
