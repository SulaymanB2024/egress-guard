/* Bounded local observation; only Chrome-native DNR rules ever act on requests. No recurring page script,
 * request headers, or profile-wide storage scan. The observer correlates only likely reporting requests. */
(function (root) {
  "use strict";
  function create({chrome: C, api, learner, tiers, decorations, fp, hosts, getState, getLearner, ready, isEnabled, isPrivate = () => false, topOf, propose, fired, save, sync, intervention}) {
    const pendingBodies = new Map(), documentBudget = new Map(), recentCookies = new Map();
    const MAX_PENDING = 64, MAX_DOCUMENTS = 256, MAX_PROBES = 4, RECENT_COOKIE_MS = 5000;
    let inFlight = 0, generation = 0;
    // A later opt-in cannot authorize data observed before an opt-out. Keep
    // outstanding probes charged against their concurrency/document limits
    // until they finish, but ignore their replies and discard staged samples.
    function discardPending() {
      generation++;
      pendingBodies.clear();
      recentCookies.clear();
    }
    const current = started => started === generation && isEnabled();
    const siteOf = (origin) => { try { return hosts.siteOf(new URL(origin).hostname); } catch { return null; } };
    const routeFor = (d, url, top) => api.routeFor(d, url, top || siteOf(d.initiator));
    function beforeRequest(d) {
      if (d.method !== "POST" || !d.requestBody || !d.documentId || d.frameId !== 0 || !isEnabled() || d.tabId < 0 || isPrivate(d.tabId)) return;
      let url;
      try { url = new URL(d.url); } catch { return; }
      const route = routeFor(d, url, topOf(d.tabId));
      if (!route) return;
      const sample = api.bodySample(d.requestBody);
      if (pendingBodies.size >= MAX_PENDING) pendingBodies.delete(pendingBodies.keys().next().value);
      pendingBodies.set(d.requestId, {url: d.url, documentId: d.documentId, ...sample, at: Date.now()});
    }
    if (C.webRequest?.onBeforeRequest) {
      C.webRequest.onBeforeRequest.addListener(beforeRequest, {urls: ["http://*/*", "https://*/*"], types: ["ping"]}, ["requestBody"]);
      C.webRequest.onBeforeRequest.addListener((d) => beforeRequest(d), {urls: [...api.BODY_URLS], types: ["xmlhttprequest"]}, ["requestBody"]);
    }

    // The existing cookie cleaner may remove a known tracker cookie before the on-demand document
    // check. Keep just its token digests briefly, scoped to its cookie jar and host.
    const digest = async (value) => {
      const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
      return Array.from(bytes, (n) => n.toString(16).padStart(2, "0")).join("");
    };
    function noteKnownCookie(c, site) {
      if (!isEnabled() || !site || c.httpOnly || c.partitionKey || c.path !== "/" || !fp) return;
      const tokens = fp.tokens(c.value);
      if (!tokens.length) return;
      const now = Date.now();
      for (const [key, row] of recentCookies) if (row.until <= now) recentCookies.delete(key);
      if (recentCookies.size >= 64) recentCookies.delete(recentCookies.keys().next().value);
      const key = [c.storeId, c.domain, c.path, c.name].join("\u0000");
      recentCookies.set(key, {site, host: c.domain.replace(/^\./, ""), hostOnly: c.hostOnly, secure: c.secure,
        storeId: c.storeId, until: now + RECENT_COOKIE_MS, tokens: Promise.all(tokens.map(digest)).catch(() => [])});
    }
    async function cookieStore(tabId) {
      if (!C.cookies?.getAllCookieStores) return null;
      const stores = await C.cookies.getAllCookieStores().catch(() => []);
      return stores.find((store) => store.tabIds.includes(tabId))?.id || null;
    }
    async function knownMatches(d, top, fields, started) {
      if (!recentCookies.size) return [];
      let source;
      try { source = new URL(d.initiator); } catch { return []; }
      const now = Date.now();
      const recent = [...recentCookies.values()].filter((row) => row.until > now && row.site === top &&
        (!row.secure || source.protocol === "https:") && (source.hostname === row.host || !row.hostOnly && source.hostname.endsWith(`.${row.host}`)));
      if (!recent.length) return [];
      const storeId = await cookieStore(d.tabId);
      if (storeId === null || !current(started)) return [];
      const tokenHashes = new Set((await Promise.all(recent.filter((row) => row.storeId === storeId).map((row) => row.tokens))).flat());
      if (!current(started)) return [];
      const hashes = await Promise.all(fields.map((field) => digest(field.value))).catch(() => []);
      return hashes.flatMap((hash, i) => tokenHashes.has(hash) ? [i] : []);
    }
    async function probe(d, top, route, fields, started) {
      const proof = C.scripting?.executeScript ? C.scripting.executeScript({target: {tabId: d.tabId, documentIds: [d.documentId]},
        func: api.matchInDocument, args: [d.initiator, fields, route.first], world: "ISOLATED", injectImmediately: true})
        .then((results) => results[0]?.documentId === d.documentId ? results[0].result : null, () => null) : Promise.resolve(null);
      const [matches, known] = await Promise.all([proof, knownMatches(d, top, fields, started)]);
      // No result (navigation or an inaccessible document) is not a negative sample.
      if (!Array.isArray(matches) && !known.length) return null;
      return new Set([...(matches || []), ...known].filter((i) => Number.isInteger(i) && i >= 0 && i < fields.length));
    }
    function record(route, name, top, source, documentId, party, tabId, now) {
      const state = getState();
      const decisions = api.observe(state.collectors, {route, name, site: top, source, documentId, now}) || [];
      for (const {subject, kind, site} of decisions) {
        const key = tiers.keyOf(kind, subject);
        if (!tiers.get(state.tiers, key)) {
          if (Object.values(state.tiers.decisions).filter((d) => api.KINDS.includes(d.kind)).length >= api.MAX_DECISIONS) continue;
          propose(kind, subject, kind === "collector-body" ? "T2" : "T1", now);
        }
        if (site === top && api.lookup(state.collectors, subject)?.entry.sites[top].sources.includes(source)) fired(key, top, tabId, party, now);
      }
      save(false);
    }
    function mixedField(route, top, name = "") {
      const state = getState();
      const subject = api.mixedField(state.collectors, route, top, name);
      if (!subject) return;
      const decision = tiers.get(state.tiers, tiers.keyOf(name ? "collector" : "collector-body", subject));
      if (decision && !decision.undone) { decision.demoted = Date.now(); decision.tier = "T0"; }
      save(true);
      sync().catch(() => {});
    }
    function observe(d, url, top, party, now) {
      const body = pendingBodies.get(d.requestId);
      pendingBodies.delete(d.requestId);
      if (!isEnabled() || !top || !url.search && !body || !getState()?.collectors) return;
      const route = routeFor(d, url, top);
      if (!route || !route.first && learner.ownSite(getLearner(), party, now)) return;
      const query = api.queryFields(url);
      // A learned field can serve more than one purpose on the same route. A
      // non-identifier or ambiguous occurrence during shadow vetoes that scope.
      if (url.search && url.search.length <= 8192) {
        const names = new Set(query.map(({name}) => name));
        let scanned = 0;
        for (const name of url.searchParams.keys()) {
          if (++scanned > 32) break;
          if (api.safeField(name) && !names.has(name)) mixedField(route, top, name);
        }
      }
      const capturedBody = body && body.url === d.url && body.documentId === d.documentId && now - body.at < 10000;
      const bodyFields = capturedBody && body.exclusive ? body.fields : [];
      const bodySubject = api.siteSubject(api.subjectOf(route), top);
      const knownBody = capturedBody && api.lookup(getState().collectors, bodySubject);
      if (!query.length && !bodyFields.length) {
        if (knownBody) mixedField(route, top);
        return;
      }
      if (inFlight >= 4) return;
      if (documentBudget.size >= MAX_DOCUMENTS && !documentBudget.has(d.documentId)) documentBudget.delete(documentBudget.keys().next().value);
      const budget = documentBudget.get(d.documentId) || 0;
      if (budget >= MAX_PROBES) return;
      documentBudget.set(d.documentId, budget + 1);
      inFlight++;
      const fields = [...query, ...bodyFields];
      const started = generation;
      probe(d, top, route, fields, started).then((matched) => {
        if (!matched || !current(started)) return;
        const source = new URL(d.initiator).hostname;
        for (let i = 0; i < query.length; i++) {
          if (matched.has(i)) record(route, query[i].name, top, source, d.documentId, party, d.tabId, now);
          else mixedField(route, top, query[i].name);
        }
        if (bodyFields.length && bodyFields.every((_, i) => matched.has(i + query.length))) record(route, "", top, source, d.documentId, party, d.tabId, now);
        else if (knownBody) mixedField(route, top);
      }).catch(() => {}).finally(() => { inFlight--; });
    }
    function blocked(d, url, top, party, now) {
      pendingBodies.delete(d.requestId);
      if (!isEnabled() || !getState()?.collectors) return;
      const route = routeFor(d, url, top);
      if (!route) return;
      const subject = api.siteSubject(api.subjectOf(route), top), key = tiers.keyOf("collector-body", subject);
      if (tiers.tierOn(tiers.get(getState().tiers, key), top) === "T2") fired(key, top, d.tabId, party, now);
    }
    function redirect(d) {
      if (!isEnabled() || !getState()?.collectors || isPrivate(d.tabId)) return;
      let url, next;
      try { url = new URL(d.url); next = new URL(d.redirectUrl); } catch { return; }
      if (url.origin !== next.origin || url.pathname !== next.pathname || !url.search || url.search === next.search) return;
      const top = topOf(d.tabId) || siteOf(d.initiator), route = routeFor(d, url, top);
      if (!route) return;
      const party = hosts.siteOf(url.hostname), now = Date.now();
      for (const name of new Set(url.searchParams.keys())) {
        if (next.searchParams.has(name) || !api.safeField(name)) continue;
        const subject = api.siteSubject(api.subjectOf(route, name), top), key = tiers.keyOf("collector", subject);
        if (tiers.tierOn(tiers.get(getState().tiers, key), top) !== "T1") continue;
        fired(key, top, d.tabId, party, now);
        intervention(top, d.tabId, url.hostname, now);
      }
    }
    if (C.webRequest?.onBeforeRedirect) C.webRequest.onBeforeRedirect.addListener((d) => {
      if (getState()) redirect(d);
      else {
        const started = generation;
        ready.then(() => { if (current(started)) redirect(d); }).catch(() => {});
      }
    }, {urls: ["http://*/*", "https://*/*"]});
    if (C.webRequest?.onErrorOccurred) C.webRequest.onErrorOccurred.addListener((d) => pendingBodies.delete(d.requestId), {urls: ["http://*/*", "https://*/*"], types: ["ping", "xmlhttprequest"]});

    // A source cookie can prove a link decoration even when it carries a different ID on each destination.
    // The navigating document may already be gone; only use cookies actually applicable to the sender's origin and store.
    async function navigation(d, url, to, now) {
      if (!isEnabled() || !decorations || !d.initiator || !url.search || !C.cookies?.getAll ||
          !root.EGParams?.decorationAllowed(url)) return;
      const from = siteOf(d.initiator);
      if (!from || learner.related(from, to) || !learner.learnable(from) || !learner.learnable(to)) return;
      const fields = api.queryFields(url).filter(({name}) => decorations.eligibleName(name));
      if (!fields.length) return;
      const started = generation;
      const storeId = await cookieStore(d.tabId);
      if (storeId === null || !current(started)) return;
      const jar = await C.cookies.getAll({url: d.initiator, storeId}).catch(() => []);
      if (!current(started)) return;
      const matched = fields.filter(({value}) => jar.slice(0, 200).some((c) => {
        if (c.httpOnly || c.partitionKey || !api.safeStorageName(c.name)) return false;
        let stored;
        try { stored = decodeURIComponent(c.value); } catch { return false; }
        return value === stored || /^_ga$|^_gid$/.test(c.name) && /^GA\d+\.\d+\.\d+\.\d+$/.test(stored) && stored.split(".").slice(-2).join(".") === value;
      }));
      if (!matched.length) return;
      for (const name of decorations.observeStoredNavigation(getState().decorations, {from, to, found: matched, now})) propose("param", name, "T1", now);
      save(false);
    }
    return {observe, blocked, navigation, noteKnownCookie, discardPending};
  }
  root.EGWorkerCollectorLearning = Object.freeze({create});
})(globalThis);
