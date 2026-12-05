/* Locally corroborated reporting endpoints. Values are compared in the sending document and never enter
 * the saved state. Native rules name only an observed endpoint, request shape and publisher scope. */
(function (root) {
  "use strict";
  const node = typeof module !== "undefined" && module.exports;
  const hosts = node ? require("./hosts.js") : root.EGHosts;
  const learner = node ? require("./learner.js") : root.EGLearner;
  const decorations = node ? require("./decorations.js") : root.EGDecorations;
  const params = node ? require("./params.js") : root.EGParams;
  const telemetry = node ? require("./telemetry.js") : root.EGTelemetry;
  const MAX_FIELDS = 4, MAX_ENTRIES = 240, MAX_SITES = 12, MAX_DOCS = 4, MAX_BODY = 4096, MAX_RULES = 240;
  const DAY = 86400000, STALE_DAYS = 30, MAX_DECISIONS = MAX_RULES / 2;
  const KINDS = Object.freeze(["collector", "collector-body"]);
  const REPORT_NAMES = ["collect", "collection", "beacon", "pixel", "track", "tracking", "telemetry", "report", "metrics"];
  const REPORT = new RegExp(`(?:^|/)(?:${REPORT_NAMES.join("|")})(?:\\.(?:gif|png|php|aspx|json))?/?$`, "i");
  const OPAQUE = /^\/[a-z0-9_-]{1,6}(?:\/[a-z0-9_-]{1,6})?\/?$/i;
  const PRIVATE_PATH = /(?:^|\/)(?:auth(?:entication|orize)?|oauth2?|login|log-in|signin|sign-in|sso|session|account|user|profile|checkout|cart|order|payment|password|reset|consent|privacy|optout|opt-out|unsubscribe|captcha|fraud)(?:[\/_\-.]|$)/i;
  const FIELD = /^[A-Za-z][A-Za-z0-9_.-]{0,47}$/;
  const KEPT = new Set(params.KEPT.map((name) => name.toLowerCase()));
  const AD_ID = /^(?:advertising[_-]?token|uid2|euid|id5(?:[_-]?id)?|ats[_-]?envelope|identity[_-]?envelope|rampid)$/i;
  const PRIVATE_KEY = /(?:auth|session|password|passcode|csrf|xsrf|token|signature|credential|captcha|consent|opt.?out|gdpr|privacy|payment|checkout|cart|order|email|phone|login|sso|jwt|secret)/i;
  const BODY_URLS = REPORT_NAMES.map((name) => `*://*/*${name}*`);

  function safeField(name) {
    return typeof name === "string" && FIELD.test(name) && !KEPT.has(name.toLowerCase()) &&
      !decorations.FUNCTIONAL.has(name.toLowerCase()) && (!PRIVATE_KEY.test(name) || AD_ID.test(name));
  }
  const safeStorageName = (name) => typeof name === "string" && name.length <= 128 && (!PRIVATE_KEY.test(name) || AD_ID.test(name));

  function safePath(path) {
    return typeof path === "string" && /^\/(?:[A-Za-z0-9_.~/-]{1,100})$/.test(path) &&
      !PRIVATE_PATH.test(path) && telemetry.normalizePath(path) === path;
  }

  /** Eligibility comes from type, method, a short non-private path, and the actual initiating document.
   * First-party collection needs a POST beacon, plus an independent tracking-source signal for opaque paths.
   * Third-party XHR and images require a recognizable collection route. No host-name guesses. */
  function routeFor(details, url, site) {
    const {type} = details, method = String(details.method || "").toLowerCase();
    if (!((type === "image" && method === "get") || (type === "xmlhttprequest" && ["get", "post"].includes(method)) ||
        (type === "ping" && method === "post"))) return null;
    const named = REPORT.test(url.pathname);
    if (!named && !(type === "ping" && OPAQUE.test(url.pathname))) return null;
    if (!site || !hosts.canScopeSite(site) || details.frameId !== 0 || !details.documentId ||
        details.documentLifecycle && details.documentLifecycle !== "active" || !safePath(url.pathname)) return null;
    let initiator;
    try { initiator = new URL(details.initiator); } catch { return null; }
    if (!/^https?:$/.test(initiator.protocol) || hosts.siteOf(initiator.hostname) !== site || !/^https?:$/.test(url.protocol) || url.username || url.password) return null;
    const party = hosts.siteOf(url.hostname);
    if (!learner.learnable(party) || !learner.learnable(site)) return null;
    const first = learner.related(site, party);
    if (first) {
      if (initiator.origin !== url.origin || type !== "ping" || method !== "post" || !(named || OPAQUE.test(url.pathname))) return null;
    } else if (!named) return null;
    return {origin: url.origin, path: url.pathname, type, method, first, opaque: first && !named};
  }

  function candidateFields(pairs, surface) {
    const counts = new Map(), values = [];
    let scanned = 0;
    for (const [name, value] of pairs) {
      if (++scanned > 32) return []; // ambiguous duplicates beyond the bounded input
      counts.set(name, (counts.get(name) || 0) + 1);
      if (safeField(name) && typeof value === "string" &&
          (learner.identifies(value, name, surface) || AD_ID.test(name) && learner.identifies(value, name, surface, null))) values.push({name, value});
    }
    return values.filter(({name}) => counts.get(name) === 1).slice(0, MAX_FIELDS);
  }

  function queryFields(url) {
    if (!url.search || url.search.length > 8192) return [];
    return candidateFields(url.searchParams, "query").filter(({name}) => url.search.startsWith(`?${name}=`) || url.search.includes(`&${name}=`));
  }

  /** Only small textual bodies. Whole-body blocking needs a payload made entirely
   * of candidate identity fields, since DNR cannot preserve other form data. */
  function bodySample(body) {
    const empty = {fields: [], exclusive: false};
    const sample = (pairs) => {
      const fields = candidateFields(pairs, "body");
      return {fields, exclusive: fields.length > 0 && fields.length === pairs.length};
    };
    if (!body || body.error) return empty;
    if (body.formData) {
      const pairs = Object.entries(body.formData);
      if (pairs.length > 32 || pairs.some(([, values]) => !Array.isArray(values) || values.length !== 1 || typeof values[0] !== "string")) return empty;
      if (pairs.reduce((n, [key, values]) => n + key.length + values[0].length, 0) > MAX_BODY) return empty;
      return sample(pairs.map(([key, values]) => [key, values[0]]));
    }
    if (!Array.isArray(body.raw) || body.raw.length !== 1 || !body.raw[0].bytes || body.raw[0].file || body.raw[0].bytes.byteLength > MAX_BODY) return empty;
    let text;
    try { text = new TextDecoder("utf-8", {fatal: true}).decode(body.raw[0].bytes); } catch { return empty; }
    if (!text || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text)) return empty;
    if (text.trimStart().startsWith("{")) {
      try {
        const parsed = JSON.parse(text);
        return parsed && !Array.isArray(parsed) && typeof parsed === "object" ? sample(Object.entries(parsed)) : empty;
      } catch { return empty; }
    }
    return /^[A-Za-z][A-Za-z0-9_.-]*=/.test(text) ? sample([...new URLSearchParams(text)]) : empty;
  }

  /** Runs on demand in the exact isolated document. It returns candidate indexes only. A cookie's GA client-id
   * suffix and named advertising fields inside small stored envelopes count as well as an exact storage value.
   * This function is serialized by chrome.scripting, so all of its constants are local. */
  function matchInDocument(origin, fields, requireTracking) {
    if (location.origin !== origin || !Array.isArray(fields) || fields.length > 8) return null;
    const privateKey = /(?:auth|session|password|passcode|csrf|xsrf|token|signature|credential|captcha|consent|opt.?out|gdpr|privacy|payment|checkout|cart|order|email|phone|login|sso|jwt|secret)/i;
    const adField = /^(?:advertising[_-]?token|uid2|euid|id5(?:[_-]?id)?|ats[_-]?envelope|identity[_-]?envelope|rampid|envelope)$/i;
    const trackingKey = /(?:^|[_.-])(?:analytics|tracking|tracker|visitor(?:[_-]?id)?|anonymous(?:[_-]?id)?|advertising|marketing|click[_-]?id|uid2|euid|id5|ats|rampid|ga|gid|fbp|fbc)(?:$|[_.-])/i;
    const found = new Set();
    const note = (name, value, cookie) => {
      if (typeof value !== "string" || value.length > 4096 || name.length > 128 || privateKey.test(name) && !adField.test(name)) return;
      try { if (cookie) value = decodeURIComponent(value); } catch { return; }
      const tracking = trackingKey.test(name) || adField.test(name);
      if (requireTracking && !tracking) return;
      const match = (stored) => { for (let i = 0; i < fields.length; i++) if (stored === fields[i].value) found.add(i); };
      match(value);
      if (cookie && /^_ga$|^_gid$/.test(name) && /^GA\d+\.\d+\.\d+\.\d+$/.test(value)) match(value.split(".").slice(-2).join("."));
      // Restrict compound storage to advertised identity-envelope fields. Refresh, auth and session tokens are excluded.
      if (tracking && value.startsWith("{")) {
        try {
          const obj = JSON.parse(value);
          const entries = Object.entries(obj).slice(0, 12);
          for (const [key, part] of entries) if (adField.test(key) && typeof part === "string") match(part);
          for (const [key, part] of entries) if (adField.test(key) && part && typeof part === "object" && !Array.isArray(part)) {
            for (const [inner, val] of Object.entries(part).slice(0, 8)) if (adField.test(inner) && typeof val === "string") match(val);
          }
        } catch { /* an ordinary storage string */ }
      }
    };
    try {
      for (const pair of document.cookie.split(";").slice(0, 64)) {
        const eq = pair.indexOf("=");
        if (eq > 0) note(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim(), true);
      }
    } catch { /* inaccessible cookies */ }
    for (const key of ["localStorage", "sessionStorage"]) {
      try {
        const storage = globalThis[key];
        for (let i = 0; i < Math.min(storage.length, 48); i++) {
          const name = storage.key(i);
          if (typeof name === "string") note(name, storage.getItem(name), false);
        }
      } catch { /* inaccessible storage */ }
    }
    return [...found];
  }

  const subjectOf = (route, name = "") => `${route.origin}${route.path} ${route.method} ${route.type}${name ? ` ?${name}` : " body"}`;
  const siteSubject = (subject, site) => `${subject} @${site}`;
  function splitSubject(subject) {
    const at = subject.lastIndexOf(" @");
    return at < 0 ? [] : [subject.slice(0, at), subject.slice(at + 2)];
  }
  function createState() { return {schema: 1, entries: {}}; }
  function validEntry(subject, entry) {
    if (!entry || !KINDS.includes(entry.kind) || !entry.route || !Number.isFinite(entry.seen) || !entry.sites || Array.isArray(entry.sites)) return false;
    const {route, kind, name} = entry;
    if (kind === "collector" && !safeField(name) || kind === "collector-body" && (name !== "" || route.method !== "post")) return false;
    let url;
    try { url = new URL(route.origin + route.path); } catch { return false; }
    if (url.origin !== route.origin || url.pathname !== route.path || subjectOf(route, name) !== subject) return false;
    const party = hosts.siteOf(url.hostname);
    if (!learner.learnable(party)) return false;
    for (const [site, evidence] of Object.entries(entry.sites)) {
      const initiator = route.first ? url.origin : `https://${site}`;
      const check = routeFor({frameId: 0, documentId: "stored", method: route.method, type: route.type, initiator}, url, site);
      if (!check || check.first !== route.first || check.opaque !== route.opaque || !evidence || !Array.isArray(evidence.docs) ||
          evidence.docs.length > MAX_DOCS || evidence.docs.some((doc) => typeof doc !== "string" || !/^[a-z0-9]{1,7}$/.test(doc))) return false;
      if (!Array.isArray(evidence.sources) || !evidence.sources.length || evidence.sources.length > MAX_SITES ||
          evidence.sources.some((source) => hosts.normalizeHost(source) !== source || hosts.siteOf(source) !== site)) return false;
    }
    return Object.keys(entry.sites).length <= MAX_SITES;
  }
  function validState(value) {
    const state = createState();
    if (!value || value.schema !== 1 || !value.entries || Array.isArray(value.entries)) return state;
    for (const [subject, entry] of Object.entries(value.entries).slice(0, MAX_ENTRIES)) if (validEntry(subject, entry)) state.entries[subject] = entry;
    return state;
  }
  function ready(entry) {
    const positive = Object.values(entry.sites).filter((e) => e.docs.length);
    return entry.route.first ? positive.some((e) => e.docs.length >= 3) : positive.length >= learner.THRESHOLD;
  }
  function observe(state, {route, name = "", site, source = site, documentId, now = Date.now()}) {
    const subject = subjectOf(route, name), kind = name ? "collector" : "collector-body";
    let entry = state.entries[subject];
    if (!entry) {
      if (Object.keys(state.entries).length >= MAX_ENTRIES) return null;
      entry = state.entries[subject] = {route, kind, name, seen: now, sites: {}};
    }
    entry.seen = now;
    let evidence = entry.sites[site];
    if (!evidence) {
      if (Object.keys(entry.sites).length >= MAX_SITES) return null;
      evidence = entry.sites[site] = {docs: [], sources: []};
    }
    if (!evidence.scoped && !evidence.sources.includes(source) && evidence.sources.length < MAX_SITES) evidence.sources.push(source);
    // Browser-generated document IDs deduplicate requests and are not stored in full.
    const doc = learner.hash(documentId);
    if (!evidence.docs.includes(doc) && evidence.docs.length < MAX_DOCS) evidence.docs.push(doc);
    // The recipient's repeated evidence supports a separately shadowed decision for each publisher.
    // A previously unseen publisher never inherits a promoted rule.
    return ready(entry) ? Object.entries(entry.sites).filter(([, e]) => !e.mixed && e.docs.length)
      .map(([where, e]) => { e.scoped = true; return {subject: siteSubject(subject, where), kind, site: where}; }) : [];
  }
  /** A previously correlated route also used this field or body for uncorroborated data on this publisher.
   * Keep the veto even if a later observation sends the advertising identity again. */
  function mixedField(state, route, site, name = "") {
    const subject = subjectOf(route, name);
    const evidence = state.entries[subject]?.sites[site];
    if (!evidence || evidence.mixed) return null;
    evidence.mixed = true;
    return siteSubject(subject, site);
  }
  function lookup(state, subject) {
    const [key, site] = splitSubject(subject);
    const entry = state.entries[key];
    return entry && Object.prototype.hasOwnProperty.call(entry.sites, site) ? {entry, site} : null;
  }
  function prune(state, now = Date.now()) {
    for (const [subject, entry] of Object.entries(state.entries)) if (!ready(entry) && now - entry.seen > STALE_DAYS * DAY) delete state.entries[subject];
  }

  /** Fixed endpoint + literal query-name boundaries, exact HTTP method and resource type. A query decision
   * removes the one learned field; a body decision can only block, after a longer shadow qualification. */
  function compile(state, enforced, {firstId, priority, excludedSites = [], ownParty = () => false}) {
    const rules = [];
    for (const decision of enforced) {
      if (rules.length > MAX_RULES - 2) break;
      const match = lookup(state, decision.subject);
      if (!match) continue;
      const {entry, site} = match;
      if (!ready(entry) || entry.sites[site].mixed || decision.off.includes(site) || excludedSites.includes(site)) continue;
      const {route, kind, name} = entry;
      const party = hosts.siteOf(new URL(route.origin).hostname);
      if (!route.first && ownParty(party)) continue;
      const exclusions = hosts.scopeExclusions(site);
      // A same-origin observation establishes the sending host. Native DNR
      // can scope initiator host suffixes, though it has no frame-id test.
      const initiators = route.first ? [new URL(route.origin).hostname] : entry.sites[site].sources;
      const condition = {isUrlFilterCaseSensitive: true, resourceTypes: [route.type], requestMethods: [route.method],
        topDomains: [site], initiatorDomains: initiators, ...(exclusions.length ? {excludedTopDomains: exclusions, excludedInitiatorDomains: exclusions} : {})};
      const prefix = `|${route.origin}${route.path}`;
      if (kind === "collector" && decision.tier === "T1") {
        const action = {type: "redirect", redirect: {transform: {queryTransform: {removeParams: [name]}}}};
        for (const suffix of [`?${name}=`, `?*&${name}=`]) rules.push({id: firstId + rules.length, priority, action, condition: {...condition, urlFilter: prefix + suffix}});
      } else if (kind === "collector-body" && decision.tier === "T2") {
        for (const suffix of ["|", "?"]) rules.push({id: firstId + rules.length, priority, action: {type: "block"}, condition: {...condition, urlFilter: prefix + suffix}});
      }
    }
    return rules;
  }

  const api = Object.freeze({KINDS, BODY_URLS, MAX_DECISIONS, safeField, safeStorageName, routeFor, queryFields, bodySample, matchInDocument, subjectOf, siteSubject, lookup, createState, validState, observe, mixedField, prune, compile});
  if (node) module.exports = api; else root.EGCollectorLearning = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
