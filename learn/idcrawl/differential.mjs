// Passive, disposable-profile differential evidence. Independent of CDP and
// of any blocker: the real-site scorer can use this same request-level test.
// The only equality key lives in this closure. Never serialize sealed requests;
// finish() returns shapes, labels and counts, not values, digests or raw paths.
import crypto from "node:crypto";
import {createRequire} from "node:module";

const require = createRequire(import.meta.url);
const {siteOf, normalizeHost} = require("../../browser/core/hosts.js");
const {related} = require("../../browser/core/learner.js");
export const ARMS = Object.freeze(["A1", "A2", "B1"]);
export const BODY_LIMIT = 65536, MAX_FIELDS = 120, MAX_PUBLISHERS = 120, MIN_UNRELATED = 5;
const WORDS = new Set("api assets auth beacon cart collect content data event events health image images index login logout page pages pixel public query register search session settings status telemetry track tracker user users verify".split(" "));
const TYPES = new Set(["{num}", "{hex}", "{uuid}", "{word}", "{other}"]);

export function structuralPath(pathname) {
  if (typeof pathname !== "string" || !pathname.startsWith("/") || pathname.length > 4096) return null;
  const parts = pathname.split(/[?#]/, 1)[0].split("/");
  if (parts.length > 33) return null;
  return parts.map((raw) => {
    if (!raw || TYPES.has(raw)) return raw;
    let p;
    try { p = decodeURIComponent(raw); } catch { return "{other}"; }
    if (/^[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}$/i.test(p)) return "{uuid}";
    if (/^\d+$/.test(p)) return "{num}";
    if (WORDS.has(p.toLowerCase())) return "{word}";
    return /^[a-f\d]{8,}$/i.test(p) ? "{hex}" : "{other}";
  }).join("/");
}

// Field *names* are the requested public schema evidence, not values. Drop
// long/dynamic or non-schema keys instead of publishing their raw spelling.
function nameOf(key) {
  return typeof key === "string" && /^[a-z_][a-z\d_-]{0,39}$/i.test(key) && !/\d{4,}|[a-f\d]{12,}/i.test(key) ? key : null;
}

function fieldsOf({url, cookie, headers, body, includeQuery = true} = {}) {
  const fields = [];
  const add = (surface, names, value) => {
    if (fields.length >= MAX_FIELDS || value === null || value === undefined) return;
    if (typeof value === "number" && (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))) return;
    if (!["string", "number", "boolean"].includes(typeof value)) return;
    const text = String(value);
    if (!text || text.length > 400) return;
    const safe = names.map((name) => name === "[]" ? name : nameOf(name));
    if (!safe.length || safe.some((name) => name === null)) return;
    const name = safe.reduce((s, n) => n === "[]" ? `${s}[]` : s ? `${s}.${n}` : n, "");
    if (name.length > 100) return;
    fields.push({surface, name, names, text, valueType: typeof value});
  };
  if (url && includeQuery) {
    try { for (const [key, value] of new URL(url).searchParams) { if (fields.length >= MAX_FIELDS) break; add("query", [key], value); } } catch {}
  }
  const readCookie = (raw) => {
    for (const pair of String(raw || "").split(";").slice(0, 64)) {
      const eq = pair.indexOf("=");
      if (eq > 0) add("cookie", [pair.slice(0, eq).trim()], pair.slice(eq + 1).trim());
    }
  };
  if (cookie) readCookie(cookie);
  if (headers && typeof headers === "object") {
    for (const [raw, value] of Object.entries(headers).slice(0, 64)) {
      const key = raw.toLowerCase();
      if (key === "cookie") { if (!cookie) readCookie(value); }
      // Proxy authentication is not a page's tracking signal; never inspect it.
      else if (key !== "proxy-authorization") add("header", [key], value);
    }
  }
  if (typeof body === "string" && body && Buffer.byteLength(body) <= BODY_LIMIT) {
    const walk = (value, keys, depth) => {
      if (depth > 6 || fields.length >= MAX_FIELDS) return;
      if (Array.isArray(value)) for (const child of value.slice(0, 50)) walk(child, [...keys, "[]"], depth + 1);
      else if (value && typeof value === "object") {
        for (const [key, child] of Object.entries(value).slice(0, 100)) if (nameOf(key)) walk(child, [...keys, key], depth + 1);
      } else add("body", keys, value);
    };
    try { walk(JSON.parse(body), [], 0); }
    catch {
      if (/^[^=&{}<>\s]{1,100}=/.test(body)) {
        for (const [key, value] of new URLSearchParams(body)) add("body", [key], value);
      }
    }
  }
  return fields;
}

export function independentPublishers(publishers, sameEntity = related) {
  const groups = [];
  for (const pub of new Set(publishers)) if (!groups.some((p) => sameEntity(p, pub))) groups.push(pub);
  return groups.length;
}

const pageKey = (publisher, page) => JSON.stringify([publisher, page]);
const fieldKey = (r, t) => JSON.stringify([r.endpoint, t.surface, t.keyId]);
const candidateKey = (r, t) => JSON.stringify([r.host, r.path, r.method, r.type, t.surface, t.name]);
const responseObserved = (r) => r.responded && !r.cached && !r.fromServiceWorker && r.status >= 200 && r.status < 400;
const refusedResponse = (r) => r.challenge || [402, 403, 429].includes(r.status);
const safeMethod = (m) => /^(GET|POST|HEAD|OPTIONS|PUT|PATCH|DELETE)$/i.test(m || "") ? m.toUpperCase() : "OTHER";
const safeType = (t) => typeof t === "string" && /^[a-z]{1,24}$/i.test(t) ? t : "Other";

export function createDifferentialRun({describe = null, sameEntity = related} = {}) {
  const secret = crypto.randomBytes(32);
  const sealed = Symbol("this-run-only");
  let closed = false;
  const hmac = (scope, value) => {
    if (closed) throw new Error("differential run is closed");
    return crypto.createHmac("sha256", secret).update(scope + "\0").update(value).digest("hex");
  };
  const sealFields = (source) => fieldsOf(source).map((f) => {
    const description = describe?.(f.text, f.name, f.surface) || {};
    // Only these numeric/boolean descriptors may pass a scorer callback.
    const safe = {};
    if (Array.isArray(description.f) && description.f.length <= 128 && description.f.every(Number.isFinite)) safe.f = description.f;
    if (typeof description.heur === "boolean") safe.heur = description.heur;
    return {surface: f.surface, name: f.name, keyId: hmac("key", JSON.stringify(f.names)),
      digest: hmac("value", JSON.stringify([f.valueType, f.text])), len: f.text.length, ...safe};
  });
  const sealRequest = (request) => {
    let u;
    try { u = new URL(request.url); } catch { return null; }
    if (!/^https?:$/.test(u.protocol)) return null;
    const host = normalizeHost(u.hostname), shape = structuralPath(u.pathname);
    if (!host || !shape) return null;
    const type = safeType(request.type), method = safeMethod(request.method || "GET");
    return {[sealed]: true, host, party: siteOf(host) || host, path: shape, method, type,
      // Different exact paths of the same structural shape cannot supply each
      // other's A/B evidence. This identity is never exported.
      endpoint: hmac("endpoint", JSON.stringify([u.origin, u.pathname, method, type])),
      fields: sealFields(request).map((t) => ({...t, receiptEligible: !["header", "cookie"].includes(t.surface) || request.headersObserved === true})),
      responded: Boolean(request.responded), status: request.status ?? null,
      cached: Boolean(request.cached || request.fromDiskCache), fromServiceWorker: Boolean(request.fromServiceWorker)};
  };
  const visits = Object.fromEntries(ARMS.map((a) => [a, new Map()]));

  function recordPage(arm, {publisher, page = 0, requests, qualified = true}) {
    if (closed || !ARMS.includes(arm)) throw new Error("invalid differential arm");
    publisher = siteOf(publisher) || normalizeHost(publisher);
    if (!publisher || !qualified) return;
    const cells = visits[arm];
    const pk = pageKey(publisher, page);
    if (cells.has(pk)) throw new Error("duplicate differential page");
    const observed = new Map();
    for (const request of requests) {
      const r = request?.[sealed] ? request : request && sealRequest(request);
      if (!r || refusedResponse(r)) continue;
      for (const t of r.fields) {
        const k = fieldKey(r, t);
        let cell = observed.get(k);
        if (!cell) observed.set(k, cell = {r, t, values: new Map()});
        const receipt = t.receiptEligible !== false && responseObserved(r), prior = cell.values.get(t.digest);
        cell.values.set(t.digest, {t, receipt: receipt || Boolean(prior?.receipt)});
      }
    }
    cells.set(pk, {publisher, page, observed});
  }

  function finish() {
    if (closed) throw new Error("differential run is closed");
    const tokens = [], candidates = new Map(), crossSite = new Map();
    let qualifiedPages = 0, incompletePages = 0;
    const pages = new Set(ARMS.flatMap((a) => [...visits[a].keys()]));
    for (const pk of pages) {
      const a = visits.A1.get(pk), again = visits.A2.get(pk), b = visits.B1.get(pk);
      if (!a || !again || !b) { incompletePages++; continue; }
      qualifiedPages++;
      for (const [k, cell] of a.observed) {
        const {r} = cell, a2 = again.observed.get(k), b1 = b.observed.get(k);
        const third = !sameEntity(a.publisher, r.party);
        for (const [digest, {t, receipt}] of cell.values) {
          const sameA = a2?.values.get(digest), sameB = b1?.values.has(digest);
          let kind = "unlabelled";
          if (a2 && b1?.values.size) kind = !sameA ? "ephemeral" : sameB ? "constant" : "persistent";
          // Response observation isn't proof of actual receipt on public sites.
          const delivered = Boolean(receipt && sameA?.receipt && b1 && [...b1.values.values()].some((v) => v.receipt));
          const name = t.name;
          const safe = {surface: t.surface, len: t.len};
          if (Array.isArray(t.f) && t.f.length <= 128 && t.f.every(Number.isFinite)) safe.f = t.f;
          if (typeof t.heur === "boolean") safe.heur = t.heur;
          tokens.push({...safe, site: a.publisher, page: a.page, host: r.host, party: r.party,
            path: r.path, method: r.method, type: r.type, third, key: name, kind, responseObserved: delivered});
          if (kind !== "persistent") continue;
          const shape = candidateKey(r, t);
          let c = candidates.get(shape);
          if (!c) candidates.set(shape, c = {host: r.host, party: r.party, path: r.path, method: r.method,
            type: r.type, surface: t.surface, key: name, firstParty: 0, thirdParty: 0, responseObserved: 0,
            attemptOnly: 0, maxUnrelatedSharedPublishers: 0});
          c[third ? "thirdParty" : "firstParty"]++;
          c[delivered ? "responseObserved" : "attemptOnly"]++;
          if (third && delivered) {
            // A single A value must recur on the same exact endpoint/key in
            // multiple unrelated publishers. Different per-site IDs do not count.
            const shared = JSON.stringify([r.endpoint, t.surface, t.keyId, digest]);
            let group = crossSite.get(shared);
            if (!group) crossSite.set(shared, group = {shape, publishers: new Set()});
            if (group.publishers.size < MAX_PUBLISHERS) group.publishers.add(a.publisher);
          }
        }
      }
    }
    for (const {shape, publishers} of crossSite.values()) {
      const c = candidates.get(shape);
      c.maxUnrelatedSharedPublishers = Math.max(c.maxUnrelatedSharedPublishers, independentPublishers(publishers, sameEntity));
    }
    // The run key and all digest-indexed state die here. No digest crosses days.
    secret.fill(0); closed = true;
    for (const visit of Object.values(visits)) visit.clear();
    return {qualifiedPages, incompletePages, tokens, candidates: [...candidates.values()].map((c) => ({...c,
      crossSiteDay: c.maxUnrelatedSharedPublishers >= MIN_UNRELATED, shadowOnly: true}))};
  }
  return {sealRequest, sealFields, recordPage, finish};
}
