/* What the Chrome companion reports to the local learning store. Pure: no browser APIs.
 *
 * Aggregates, never one row per request (docs/learning-system.md): in memory, per (top site, third party) for the
 * current day, how many requests of each type it saw (and to which of its host names and paths), how many carried identifier evidence, how many were beacons or
 * pixels, how many were blocked and by which list, which learned decisions fired at which tier, and consent outcomes.
 * Plus feedback events: the user's allows, undos, pauses, Relaxed switches and timed exceptions shortly after a block,
 * and reloads right after one. The worker sends a bounded batch through the registered native learning host
 * and drops it when that optional local integration is unavailable. Browsing aggregates never use a network proxy.
 *
 * Batch contract (the native receiver validates it before learn/store.py):
 *   {"schema": 1,
 *    "observations": [{"layer": "browser", "actor": <top site>, "host": <third party>, "count", "blocked", "features": {...}}],
 *    "feedback": [{"host", "signal", "site", "detail"}]}
 * Feature numbers add up in the store (keys ending _min / _max keep extremes), nested objects merge. Kept: request types,
 * structural path shapes (up to MAX_PATHS per row, no path text), parameter names and counts. No full URLs. */
(function (root) {
  "use strict";

  const SCHEMA = 1;
  const MAX_BYTES = 256 * 1024;
  const MAX_ROWS = 6000, MAX_FEEDBACK = 500, MAX_PATHS = 8, MAX_QNAMES = 16, MAX_KEYS = 24;
  // The native receiver refuses a whole batch for one entry outside these (learn/ingest.py).
  const BATCH_ROWS = 2000, BATCH_FEEDBACK = 200;
  const MAX_REQUESTS = 1_000_000, MAX_FEATURE = 1e12;
  const HOST = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{1,63}$/;
  const KEY = /^[A-Za-z0-9_.:-]{1,64}$/;
  // learn/store.py SIGNALS (tests/browser/telemetry.test.cjs keeps them in step).
  const SIGNALS = Object.freeze(["allow", "undo", "pause", "relax", "exception", "user_block", "retry_storm", "reload_after_block",
    "blocked_still_working"]);
  const BEACON_TYPES = new Set(["ping", "csp_report"]);
  // A decoded query key can itself be an email address.
  const NAME = /^[A-Za-z0-9_.~!$'()*+\[\]:-]{1,64}$/;

  /**
   * Feature keys may hold only letters, digits and _.:- (at most 64). Paths and parameter names are written reversibly:
   * "/" becomes ":", "_" becomes "__", any other byte "_hh" (hex). A key cut to fit ends in "_zz" (never a hex pair).
   * learn/browser_classifier.py decode_key reads them back.
   */
  function encodeKey(text) {
    if (typeof text !== "string" || !text) return null;
    const pieces = [];
    let size = 0, cut = false;
    for (const byte of new TextEncoder().encode(text)) {
      const ch = String.fromCharCode(byte);
      const piece = ch === "/" ? ":" : ch === "_" ? "__" : /[A-Za-z0-9.-]/.test(ch) ? ch : `_${byte.toString(16).padStart(2, "0")}`;
      pieces.push(piece);
      size += piece.length;
    }
    if (size > 64) {
      // Whole pieces only, so an escape is never split, then the cut mark.
      cut = true;
      size = 0;
      let keep = 0;
      while (keep < pieces.length && size + pieces[keep].length <= 61) size += pieces[keep++].length;
      pieces.length = keep;
    }
    return pieces.join("") + (cut ? "_zz" : "");
  }
  function decodeKey(key) {
    if (typeof key !== "string") return null;
    const bytes = [];
    for (let i = 0; i < key.length; i++) {
      const ch = key[i];
      if (ch === ":") bytes.push(0x2f);
      else if (ch !== "_") bytes.push(ch.charCodeAt(0));
      else if (key[i + 1] === "_") { bytes.push(0x5f); i++; }
      else if (key.slice(i + 1, i + 3) === "zz") return {text: new TextDecoder().decode(new Uint8Array(bytes)), truncated: true};
      else { bytes.push(parseInt(key.slice(i + 1, i + 3), 16)); i += 2; }
    }
    return {text: new TextDecoder().decode(new Uint8Array(bytes)), truncated: false};
  }

  // Native ingest and the weekly popup both use local calendar days. A cookie
  // decision can return after midnight or even after a newer observation.
  function day(now) {
    const d = new Date(now);
    return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
  }
  const rowKey = (date, site, party) => date + "\u0000" + site + "\u0000" + party;

  function create(now = Date.now()) { return {day: day(now), rows: new Map(), feedback: [], dropped: 0}; }

  function row(agg, site, party, now) {
    if (typeof site !== "string" || !HOST.test(site) || typeof party !== "string" || !HOST.test(party)) return null;
    const ts = Math.floor(now / 1000);
    if (!Number.isFinite(ts) || ts < 0 || ts > MAX_FEATURE) return null;
    const date = day(now);
    const key = rowKey(date, site, party);
    let r = agg.rows.get(key);
    if (!r) {
      if (agg.rows.size >= MAX_ROWS) { agg.dropped++; return null; }
      r = {day: date, site, party, count: 0, blocked: 0, features: {first_ts_min: ts, last_ts_max: ts}};
      agg.rows.set(key, r);
    } else {
      // Cookie lookups can finish out of request order.
      r.features.first_ts_min = Math.min(r.features.first_ts_min, ts);
      r.features.last_ts_max = Math.max(r.features.last_ts_max, ts);
    }
    return r;
  }
  function add(obj, key, n = 1, max = MAX_KEYS) {
    if (typeof key !== "string" || !KEY.test(key) || !Number.isInteger(n) || n <= 0) return;
    if (!(key in obj) && Object.keys(obj).length >= max) return;
    const next = (obj[key] || 0) + n;
    if (next <= MAX_FEATURE) obj[key] = next;
  }
  // Names such as "constructor" are ordinary counters, including for the key budget.
  const sub = (r, name) => r.features[name] || (r.features[name] = Object.create(null));

  function requestRow(agg, site, party, type, now) {
    const r = row(agg, site, party, now);
    if (!r) return null;
    if (r.count >= MAX_REQUESTS) { agg.dropped++; return null; }
    r.count++;
    add(sub(r, "types"), type || "other");
    return r;
  }

  const PRIVATE_PARENT = /^(?:users?|accounts?|members?|customers?|patients?|profiles?|u|auth|oauth2?|sso|login|access|codes?|keys?|apikey|credentials?|reset|password-reset|reset-password|recover|recovery|tokens?|sessions?|invite|invites|invitations|activate|activation|verify|verification)$/i;
  const PUBLIC_ACCOUNT = /^(?:me|self|current)$/i;
  /** Retain endpoint structure while redacting common identifier patterns. Decode before classifying, before truncation. */
  function normalizePath(path) {
    if (typeof path !== "string" || !path.startsWith("/") || path.length > 4096) return null;
    const segments = path.split(/[?#]/, 1)[0].split("/");
    let previous = "";
    return segments.map((raw) => {
      let part = raw;
      try {
        for (let n = 0; n < 3 && /%[0-9a-f]{2}/i.test(part); n++) {
          const next = decodeURIComponent(part);
          if (next === part) break;
          part = next;
        }
      } catch { part = "_id"; }
      const privateValue = (PRIVATE_PARENT.test(previous) && part && !PUBLIC_ACCOUNT.test(part)) ||
        /[@\\/;%?#=\u0000-\u0020\u007f]/.test(part) || part.length > 64 ||
        /\d{4,}/.test(part) || /[a-f0-9]{12,}/i.test(part) ||
        /^[a-z0-9_-]{20,}(?:\.[a-z0-9_-]+)*$/i.test(part) ||
        (/^[a-z0-9_-]{12,}(?:\.[a-z0-9_-]+)*$/i.test(part) && /[A-Z]/.test(part) && /[a-z0-9]/.test(part)) ||
        /^[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+$/i.test(part);
      previous = part;
      return privateValue ? "_id" : part;
    }).join("/");
  }
  // Mirror learn/path_privacy.py at collection, before storage.session or
  // native messaging. normalizePath above also serves the separate local
  // collector's exact-route eligibility check and must not be used to export text.
  const WORDS = new Set(("api assets auth beacon cart collect content data event events health image images " +
    "index login logout page pages pixel public query register search session settings " +
    "status telemetry track tracker user users verify").split(" "));
  const TOKEN = /^\{(?:num|hex|uuid|word|other)\}$/;
  const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
  function segmentType(raw) {
    if (!raw || TOKEN.test(raw)) return raw;
    let part = raw;
    try { if (raw.includes("%")) part = decodeURIComponent(raw); } catch { return "{other}"; }
    if (UUID.test(part)) return "{uuid}";
    if (/^[0-9]+$/.test(part)) return "{num}";
    if (WORDS.has(part.toLowerCase())) return "{word}";
    if (/^[a-f0-9]{8,}$/i.test(part)) return "{hex}";
    return "{other}";
  }
  function cleanPath(path) {
    if (typeof path !== "string" || !path.startsWith("/") || path.length > 4096) return null;
    const parts = path.split(/[?#]/, 1)[0].split("/", 34);
    if (parts.length > 33) return null;
    const encoded = encodeKey(parts.map(segmentType).join("/"));
    // A truncated shape is ambiguous. Keep the observation, omit just this feature.
    return encoded.endsWith("_zz") ? null : encoded;
  }

  /**
   * A request that left the browser. {site, party, type, path, qnames (parameter names), ids (identifier-like values
   * in the query), cookie (the party holds an identifying cookie), now}.
   */
  function request(agg, {site, party, type, host = null, path = null, qnames = [], ids = 0, cookie = false, now = Date.now()}) {
    const r = requestRow(agg, site, party, type, now);
    if (!r) return;
    if (cookie) r.features.id_cookie = (r.features.id_cookie || 0) + 1;
    if (ids) r.features.id_query = (r.features.id_query || 0) + 1;
    // A beacon is a ping or report, or an image or XHR whose only job is to carry an identifier (a pixel, a collect call).
    if (BEACON_TYPES.has(type) || (ids && (type === "image" || type === "xmlhttprequest"))) r.features.beacon = (r.features.beacon || 0) + 1;
    const p = cleanPath(path);
    if (p) add(sub(r, "paths"), p, 1, MAX_PATHS);
    if (typeof host === "string" && host) add(sub(r, "hosts"), host.slice(0, 253), 1, MAX_PATHS);
    if (Array.isArray(qnames)) {
      for (const name of qnames.slice(0, MAX_QNAMES)) {
        if (typeof name === "string" && NAME.test(name)) add(sub(r, "qnames"), encodeKey(name), 1, MAX_QNAMES);
      }
    }
  }

  /** A request a rule blocked. category: the list or "learned"; "unknown" when Chrome does not say. */
  function blocked(agg, {site, party, type, category = "unknown", host = null, path = null, now = Date.now()}) {
    const r = requestRow(agg, site, party, type, now);
    if (!r) return;
    r.blocked++;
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

  /**
   * An email click tracker the companion handled: "direct" (the destination opened without the tracker), "stopped" (the
   * link stopped on the page that names the service), "opened" (the user went through anyway). On the tracker's own row.
   */
  function email(agg, {party, outcome, now = Date.now()}) {
    const r = row(agg, party, party, now);
    if (r && ["direct", "stopped", "opened"].includes(outcome)) add(sub(r, "email"), outcome);
  }

  // The companion's own row: a snapshot of its learned decisions by state, kept as the day's largest (the store keeps
  // the maximum of keys ending _max rather than adding them).
  const COMPANION = "companion.invalid";
  function snapshot(agg, counts, now = Date.now()) {
    if (!counts) return;
    const r = row(agg, COMPANION, COMPANION, now);
    if (!r) return;
    for (const state of ["shadow", "active", "demoted", "undone"]) {
      const value = counts[state];
      const n = Number.isInteger(value) && value >= 0 && value <= MAX_FEATURE ? value : 0;
      r.features[`decisions_${state}_max`] = Math.max(r.features[`decisions_${state}_max`] || 0, n);
    }
  }

  /** A feedback event. Unknown signals are refused (the store would refuse them too). */
  function feedback(agg, {host, signal, site = null}) {
    if (!SIGNALS.includes(signal) || typeof host !== "string" || !HOST.test(host)) return false;
    if (agg.feedback.length >= MAX_FEEDBACK) { agg.dropped++; return false; }
    // The native model uses signals only. Never queue a learned URL or free-form detail.
    agg.feedback.push({host, signal, site: typeof site === "string" && HOST.test(site) ? site : null, detail: null});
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
      if (obs.length >= BATCH_ROWS) break;
      const text = JSON.stringify({day: r.day, layer: "browser", actor: r.site, host: r.party, count: r.count, blocked: r.blocked, features: r.features});
      if (size + text.length + 1 > maxBytes) break;
      obs.push(text); size += text.length + 1;
      agg.rows.delete(key);
    }
    while (agg.feedback.length && fb.length < BATCH_FEEDBACK) {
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

  const api = Object.freeze({SCHEMA, MAX_BYTES, BATCH_ROWS, BATCH_FEEDBACK, HOST, KEY, SIGNALS, COMPANION, encodeKey, decodeKey, normalizePath, email, snapshot, create, request, blocked, decision, consent, feedback, drain, empty, stale, day, rowKey});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGTelemetry = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
