/* What the Chrome companion reports to the local learning store. Pure: no browser APIs.
 *
 * Aggregates, never one row per request (docs/learning-system.md): in memory, per (top site, third party) for the
 * current day, how many requests of each type it saw (and to which of its host names and paths), how many carried identifier evidence, how many were beacons or
 * pixels, how many were blocked and by which list, which learned decisions fired at which tier, and consent outcomes.
 * Plus feedback events: the user's allows, undos, pauses, Relaxed switches and timed exceptions shortly after a block,
 * and reloads right after one. The worker posts a batch every few minutes to the local guard
 * (http://egress-guard.invalid/learn, answered only by the system proxy on this Mac) and drops it if nobody answers.
 *
 * Batch contract (the proxy's /learn endpoint stores it with learn/store.py):
 *   {"schema": 1,
 *    "observations": [{"layer": "browser", "actor": <top site>, "host": <third party>, "count", "blocked", "features": {...}}],
 *    "feedback": [{"host", "signal", "site", "detail"}]}
 * Feature numbers add up in the store (keys ending _min / _max keep extremes), nested objects merge. Kept: request types,
 * paths (up to MAX_PATHS per row, never query values), query parameter names, counts. Never values, never full URLs. */
(function (root) {
  "use strict";

  const SCHEMA = 1;
  const MAX_BYTES = 256 * 1024;
  const MAX_ROWS = 6000, MAX_FEEDBACK = 500, MAX_PATHS = 8, MAX_QNAMES = 16, MAX_KEYS = 24;
  // learn/store.py SIGNALS (tests/browser/telemetry.test.cjs keeps them in step).
  const SIGNALS = Object.freeze(["allow", "undo", "pause", "relax", "exception", "user_block", "retry_storm", "reload_after_block",
    "blocked_still_working"]);
  const BEACON_TYPES = new Set(["ping", "csp_report"]);
  const NAME = /^[A-Za-z0-9_.~!$'()*+\[\]:@-]{1,64}$/;

  const day = (now) => new Date(now).toISOString().slice(0, 10);

  function create(now = Date.now()) { return {day: day(now), rows: new Map(), feedback: [], dropped: 0}; }

  function row(agg, site, party, now) {
    if (typeof site !== "string" || !site || typeof party !== "string" || !party) return null;
    const key = `${site}\u0000${party}`;
    let r = agg.rows.get(key);
    if (!r) {
      if (agg.rows.size >= MAX_ROWS) { agg.dropped++; return null; }
      r = {site, party, count: 0, blocked: 0, features: {first_ts_min: Math.floor(now / 1000), last_ts_max: 0}};
      agg.rows.set(key, r);
    }
    r.features.last_ts_max = Math.floor(now / 1000);
    return r;
  }
  function add(obj, key, n = 1, max = MAX_KEYS) {
    if (typeof key !== "string" || !key) return;
    if (!(key in obj) && Object.keys(obj).length >= max) return;
    obj[key] = (obj[key] || 0) + n;
  }
  const sub = (r, name) => r.features[name] || (r.features[name] = {});
  const cleanPath = (path) => (typeof path === "string" && path.startsWith("/") ? path.slice(0, 96) : null);

  /**
   * A request that left the browser. {site, party, type, path, qnames (parameter names), ids (identifier-like values
   * in the query), cookie (the party holds an identifying cookie), now}.
   */
  function request(agg, {site, party, type, host = null, path = null, qnames = [], ids = 0, cookie = false, now = Date.now()}) {
    const r = row(agg, site, party, now);
    if (!r) return;
    r.count++;
    add(sub(r, "types"), type || "other");
    if (cookie) r.features.id_cookie = (r.features.id_cookie || 0) + 1;
    if (ids) r.features.id_query = (r.features.id_query || 0) + 1;
    // A beacon is a ping or report, or an image or XHR whose only job is to carry an identifier (a pixel, a collect call).
    if (BEACON_TYPES.has(type) || (ids && (type === "image" || type === "xmlhttprequest"))) r.features.beacon = (r.features.beacon || 0) + 1;
    const p = cleanPath(path);
    if (p) add(sub(r, "paths"), p, 1, MAX_PATHS);
    if (typeof host === "string" && host) add(sub(r, "hosts"), host.slice(0, 253), 1, MAX_PATHS);
    for (const name of qnames.slice(0, MAX_QNAMES)) if (NAME.test(name)) add(sub(r, "qnames"), name, 1, MAX_QNAMES);
  }

  /** A request a rule blocked. category: the list or "learned"; "unknown" when Chrome does not say. */
  function blocked(agg, {site, party, type, category = "unknown", host = null, path = null, now = Date.now()}) {
    const r = row(agg, site, party, now);
    if (!r) return;
    r.count++;
    r.blocked++;
    add(sub(r, "types"), type || "other");
    add(sub(r, "blocked_by"), category || "unknown");
    const p = cleanPath(path);
    if (p) add(sub(r, "blocked_paths"), p, 1, MAX_PATHS);
    if (typeof host === "string" && host) add(sub(r, "hosts"), host.slice(0, 253), 1, MAX_PATHS);
  }

  /** A learned decision fired (or would have, in shadow): kind party|param|cookie|url at tier T0..T2. */
  function decision(agg, {site, party, kind, tier, now = Date.now()}) {
    const r = row(agg, site, party, now);
    if (r) add(sub(r, "learned"), `${kind}_${tier}`);
  }

  /** A consent outcome on a site: rejected, accepted-fixed, accepted-left, vetoed, error. Reported on the site's own row. */
  function consent(agg, {site, outcome, n = 1, now = Date.now()}) {
    const r = row(agg, site, site, now);
    if (r) add(sub(r, "consent"), outcome, n);
  }

  /** A feedback event. Unknown signals are refused (the store would refuse them too). */
  function feedback(agg, {host, signal, site = null, detail = null}) {
    if (!SIGNALS.includes(signal) || typeof host !== "string" || !host) return false;
    if (agg.feedback.length >= MAX_FEEDBACK) { agg.dropped++; return false; }
    agg.feedback.push({host: host.slice(0, 253), signal, site: typeof site === "string" ? site.slice(0, 253) : null,
      detail: typeof detail === "string" ? detail.slice(0, 200) : null});
    return true;
  }

  const empty = (agg) => !agg.rows.size && !agg.feedback.length;

  /**
   * Take one batch out of the aggregate: the JSON body (at most maxBytes) or null when there is nothing to send. Rows and
   * feedback that do not fit stay for the next batch.
   */
  function drain(agg, {maxBytes = MAX_BYTES} = {}) {
    if (empty(agg)) return null;
    const head = `{"schema":${SCHEMA},"observations":[`, mid = `],"feedback":[`, tail = "]}";
    let size = head.length + mid.length + tail.length;
    const obs = [], fb = [];
    for (const [key, r] of agg.rows) {
      const text = JSON.stringify({layer: "browser", actor: r.site, host: r.party, count: r.count, blocked: r.blocked, features: r.features});
      if (size + text.length + 1 > maxBytes) break;
      obs.push(text); size += text.length + 1;
      agg.rows.delete(key);
    }
    while (agg.feedback.length) {
      const text = JSON.stringify(agg.feedback[0]);
      if (size + text.length + 1 > maxBytes) break;
      fb.push(text); size += text.length + 1;
      agg.feedback.shift();
    }
    if (!obs.length && !fb.length) {
      // One row larger than a whole batch cannot happen with the caps above; drop it rather than wedge the queue.
      const first = agg.rows.keys().next();
      if (!first.done) agg.rows.delete(first.value); else agg.feedback.shift();
      agg.dropped++;
      return null;
    }
    return head + obs.join(",") + mid + fb.join(",") + tail;
  }

  /** A new day starts a new aggregate; the caller sends what the old one holds first. */
  const stale = (agg, now = Date.now()) => agg.day !== day(now);

  const api = Object.freeze({SCHEMA, MAX_BYTES, SIGNALS, create, request, blocked, decision, consent, feedback, drain, empty, stale, day});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGTelemetry = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
