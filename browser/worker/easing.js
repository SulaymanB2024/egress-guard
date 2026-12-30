/* Breakage as a guardrail: curated rules that keep breaking a site are eased there automatically (Chrome).
 *
 * When a page breaks just after the companion blocked something on it, people reload it, pause the site, switch it to
 * Relaxed or allow the request. Each of those is a breakage signal. This module keeps, per site, the requests the
 * built-in lists blocked there in the last minutes, and charges each signal to the blocked hosts whose loss can break a
 * page (scripts, frames, data requests, styles, fonts, media; never images or pings). When the same rule (one host,
 * one list) is charged EASE_AT times on the same site within EVIDENCE_DAYS, and at least one of those was the owner
 * pausing the site, switching it to Relaxed or allowing a request there (a reload alone can be anything), it is eased
 * on that site: its requests go through with their cookies removed both ways ("strip"), instead of being blocked.
 * Everywhere else the rule still blocks.
 *
 * Every easing is logged, shown in the popup for the site with a "Block again" switch, and ends after EASE_DAYS.
 * Never eased: malware and phishing blocks, the owner's own blocks, learned decisions (worker/learning.js demotes
 * those itself), a host the owner put back with "Block again", or a navigation. At most MAX_PER_SITE rules per site.
 *
 * The state is one storage.local entry; the DNR rules come from compile(), which worker/policy.js adds to its
 * dynamic rules at priority EASE_PRIORITY: above the curated lists and their stubs, below the owner's own rules. */
(function (root) {
  "use strict";
  const KEY = "egressGuardEasing";
  const SCHEMA = 1;
  const EASE_AT = 2;                     // signals on one site that ease a rule there
  const EVIDENCE_DAYS = 14;              // how long a signal counts
  const EASE_DAYS = 30;                  // how long an easing lasts
  const WINDOW_MS = 10 * 60000;          // blocks this recent on a site are what a signal can be about (as learning.js)
  const RELOAD_MS = 5000;                // a reload this soon after a block is a signal about that block (as learning.js)
  const SIGNAL_GAP_MS = 30000;           // one breakage seen through several signals at once counts once
  const MAX_PER_SITE = 5, MAX_EASED = 200, MAX_EVIDENCE = 2000, MAX_LOG = 50, MAX_SITE_BLOCKS = 48, MAX_SITES = 300;
  const MAX_CHARGED = 6;                 // a signal charges at most this many hosts (the most recent blocks)
  const EASE_PRIORITY = 19;              // above list rules (17) and stubs (18); below the owner's allows (20) and threats (30)
  // Request types whose loss can break a page. Images, pings, beacons and reports cannot.
  const BREAKING_TYPES = new Set(["script", "sub_frame", "xmlhttprequest", "stylesheet", "font", "media", "websocket", "object", "webtransport", "other"]);
  // Never eased: the owner's own rules, learned decisions, malware and phishing, Strict, No scripts and Isolation, link
  // and parameter cleaning (they rewrite, not block), click-to-load embeds (one click loads them), and ad-block-recovery
  // walls (easing one brings the wall back), and session replay (no page needs it to work).
  const NEVER = /^(user|threats|learned|client-hints|strict|noscript|isolat|preparation|links|params|clean|scanner|embeds|ad-recovery|replay)/;
  const RESOURCE_TYPES = ["sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest", "ping", "csp_report", "media", "websocket", "webtransport", "webbundle", "other"];
  const keyOf = (site, host) => `${site} ${host}`;
  const DAY = 86400000;

  function createState() { return {schema: SCHEMA, evidence: {}, eased: {}, kept: {}, log: []}; }

  /** Stored state, validated; anything malformed is dropped rather than trusted. */
  function cleanState(raw, now = Date.now()) {
    const out = createState();
    if (!raw || typeof raw !== "object" || raw.schema !== SCHEMA) return out;
    const text = (v, max = 253) => typeof v === "string" && v.length > 0 && v.length <= max;
    for (const [key, e] of Object.entries(raw.evidence || {}).slice(0, MAX_EVIDENCE)) {
      if (!e || !text(e.site) || !text(e.host) || !text(e.list, 40) || key !== keyOf(e.site, e.host) || !Array.isArray(e.at)) continue;
      const recent = (list) => (Array.isArray(list) ? list : []).filter((t) => Number.isFinite(t) && now - t < EVIDENCE_DAYS * DAY).slice(-10);
      const at = recent(e.at);
      if (at.length) out.evidence[key] = {site: e.site, host: e.host, list: e.list, at, firm: recent(e.firm)};
    }
    for (const [key, e] of Object.entries(raw.eased || {}).slice(0, MAX_EASED)) {
      if (!e || !text(e.site) || !text(e.host) || !text(e.list, 40) || key !== keyOf(e.site, e.host) || !Number.isFinite(e.at) || !Number.isFinite(e.until)) continue;
      if (e.until > now && e.until - e.at <= EASE_DAYS * DAY) out.eased[key] = {site: e.site, host: e.host, list: e.list, at: e.at, until: e.until, why: text(e.why, 80) ? e.why : "breakage"};
    }
    for (const [key, at] of Object.entries(raw.kept || {}).slice(0, MAX_EASED)) if (Number.isFinite(at) && /^\S+ \S+$/.test(key)) out.kept[key] = at;
    out.log = Array.isArray(raw.log) ? raw.log.filter((x) => x && text(x.site) && text(x.host) && Number.isFinite(x.at) && text(x.action, 20)).slice(-MAX_LOG) : [];
    return out;
  }

  /**
   * Charge a breakage signal on `site` to `candidates` ([{host, list}], newest first). Returns the rules this signal
   * eases: [{site, host, list}]. `firm` when the owner acted on the site (pause, Relaxed, an allow), not just reloaded.
   */
  function charge(state, site, candidates, {now = Date.now(), firm = false, why = "breakage"} = {}) {
    const eased = [];
    const seen = new Set();
    for (const {host, list} of candidates) {
      if (seen.size >= MAX_CHARGED || seen.has(host)) continue;
      seen.add(host);
      const key = keyOf(site, host);
      if (state.eased[key] || state.kept[key]) continue;
      const e = state.evidence[key] || (state.evidence[key] = {site, host, list, at: [], firm: []});
      e.list = list;
      // One breakage seen through several signals (a reload, then a pause) counts once, but keeps the firmer of them.
      const fresh = (list) => (list || []).filter((t) => now - t < EVIDENCE_DAYS * DAY);
      e.at = fresh(e.at);
      e.firm = fresh(e.firm);
      if (!e.at.length || now - e.at[e.at.length - 1] >= SIGNAL_GAP_MS) e.at.push(now);
      if (firm && (!e.firm.length || now - e.firm[e.firm.length - 1] >= SIGNAL_GAP_MS)) e.firm.push(now);
      const count = e.at.length;
      const onSite = Object.values(state.eased).filter((x) => x.site === site).length;
      if (count >= EASE_AT && e.firm.length > 0 && onSite < MAX_PER_SITE && Object.keys(state.eased).length < MAX_EASED) {
        state.eased[key] = {site, host, list, at: now, until: now + EASE_DAYS * DAY, why: `${why}, ${count} times`};
        delete state.evidence[key];
        state.log.push({at: now, site, host, list, action: "eased"});
        eased.push({site, host, list});
      }
    }
    const keys = Object.keys(state.evidence);
    if (keys.length > MAX_EVIDENCE) for (const k of keys.slice(0, keys.length - MAX_EVIDENCE)) delete state.evidence[k];
    if (state.log.length > MAX_LOG) state.log.splice(0, state.log.length - MAX_LOG);
    return eased;
  }

  /** "Block again": the rule blocks on this site again, and is never eased here automatically. */
  function blockAgain(state, site, host, now = Date.now()) {
    const key = keyOf(site, host);
    const had = state.eased[key];
    delete state.eased[key];
    delete state.evidence[key];
    state.kept[key] = now;
    if (had) state.log.push({at: now, site, host, list: had.list, action: "blocked again"});
    return Boolean(had);
  }

  /** Easings past their end are dropped. Returns true when something ended. */
  function expire(state, now = Date.now()) {
    let ended = false;
    for (const [key, e] of Object.entries(state.eased)) if (e.until <= now) {
      delete state.eased[key]; ended = true;
      state.log.push({at: now, site: e.site, host: e.host, list: e.list, action: "ended"});
    }
    return ended;
  }

  /**
   * DNR rules: per eased rule, an allow and a cookie strip, both on that site's pages only. The strip sits one priority
   * above the allow: Chrome skips a header change ranked level with or below the allow that matched (checked in
   * headless Chrome 158, Dec 4, 2026). The owner's own allows (20) still outrank it.
   */
  function compile(state, {firstId, priority = EASE_PRIORITY, now = Date.now(), only = null}) {
    if (!Number.isSafeInteger(firstId)) throw new Error("eased rules need a first id");
    const rules = [];
    let id = firstId;
    for (const e of Object.values(state.eased).sort((a, b) => a.at - b.at || (a.host < b.host ? -1 : 1))) {
      if (e.until <= now || (only && !only(e.site))) continue;
      const condition = {requestDomains: [e.host], topDomains: [e.site], resourceTypes: RESOURCE_TYPES};
      rules.push({id: id++, priority, action: {type: "allow"}, condition});
      rules.push({id: id++, priority: priority + 1, action: {type: "modifyHeaders", requestHeaders: [{header: "cookie", operation: "remove"}],
        responseHeaders: [{header: "set-cookie", operation: "remove"}]}, condition});
    }
    return rules;
  }

  /**
   * The worker side: listens for blocks and reloads, takes the popup's signals, keeps the state in storage, and asks the
   * policy to recompile when an easing starts or ends.
   * @param {object} deps chrome; hosts (core/hosts.js); isThreat(host) -> Promise<boolean>; siteOfTab(tabId) -> site|null;
   *   suspectOf(tabId, site) -> {hosts}|null (worker/learning.js: a reload just after a block, not one the worker made);
   *   sync() recompiles the policy.
   */
  function create({chrome: C, hosts, isThreat, siteOfTab, isPrivate = () => false, suspectOf, sync}) {
    let state = createState();
    const loaded = C.storage.local.get(KEY).then((r) => { state = cleanState(r[KEY]); }, () => {});
    const siteBlocks = new Map();        // site -> [{host, list, type, at}], newest last
    let saving = Promise.resolve();
    const save = () => { saving = saving.then(() => C.storage.local.set({[KEY]: state})).catch(() => {}); return saving; };

    /** A request a curated list blocked (onRuleMatchedDebug with the worker's reading of its list). */
    function observe(request, source) {
      if (!source || !source.list || NEVER.test(source.list) || !request || request.type === "main_frame") return;
      const type = request.type || "other";
      if (!BREAKING_TYPES.has(type)) return;
      if (isPrivate(request.tabId)) return;   // what breaks in a private window is not written down
      const site = siteOfTab(request.tabId) || (request.initiator ? hosts.siteOf(hosts.hostOfUrl(request.initiator) || "") : null);
      const host = hosts.normalizeHost(hosts.hostOfUrl(request.url) || "");
      if (!site || !host || hosts.siteOf(host) === site) return;
      let list = siteBlocks.get(site);
      if (!list) {
        if (siteBlocks.size >= MAX_SITES) siteBlocks.delete(siteBlocks.keys().next().value);
        siteBlocks.set(site, list = []);
      }
      list.push({host, list: source.list, type, at: Date.now()});
      if (list.length > MAX_SITE_BLOCKS) list.splice(0, list.length - MAX_SITE_BLOCKS);
    }

    /** Curated blocks on `site` a signal can be about, newest first, limited to `only` hosts when given. */
    function candidates(site, {within = WINDOW_MS, only = null, now = Date.now()} = {}) {
      const list = (siteBlocks.get(site) || []).filter((b) => now - b.at <= within && (!only || only.includes(b.host)));
      return list.slice().reverse();
    }

    async function apply(site, found, opts) {
      await loaded;
      const safe = [];
      for (const c of found) if (!(await isThreat(c.host).catch(() => true))) safe.push(c);
      if (!safe.length) return [];
      const eased = charge(state, site, safe, opts);
      await save();
      if (eased.length) await sync().catch(() => {});
      return eased;
    }

    /**
     * A signal from the popup (worker/messages.js noteBreakage): pause, relax, exception or allow on `site`, about the
     * hosts blocked there recently (or the one host the owner named).
     */
    function signal(site, kind, {hosts: involved = [], named = null} = {}) {
      if (!site) return Promise.resolve([]);
      const found = candidates(site, {only: named ? [named] : involved.length ? involved : null});
      return apply(site, found, {firm: true, why: kind === "relax" ? "switched to Relaxed" : kind === "pause" ? "paused" : "allowed"});
    }

    // A reload just after a block (learning.js has already judged it: it is not a reload the worker made).
    if (C.webNavigation && C.webNavigation.onCommitted) C.webNavigation.onCommitted.addListener((d) => {
      if (d.frameId !== 0 || d.transitionType !== "reload") return;
      const site = hosts.siteOf(hosts.hostOfUrl(d.url) || "");
      const suspect = site && suspectOf(d.tabId, site);
      if (!suspect) return;
      const found = candidates(site, {within: RELOAD_MS + 2000, only: suspect.hosts});
      if (found.length) apply(site, found, {why: "reloaded just after a block"}).catch(() => {});
    }, {url: [{schemes: ["http", "https"]}]});

    async function tick(now = Date.now()) {
      await loaded;
      if (expire(state, now)) { await save(); await sync().catch(() => {}); }
    }

    /** Block again. `recompile` false when the caller recompiles itself (a popup message runs inside the policy's queue). */
    async function again(site, host, {recompile = true} = {}) {
      await loaded;
      const had = blockAgain(state, site, host);
      await save();
      if (had && recompile) await sync().catch(() => {});
      return {ok: true, site, host, had};
    }

    /** What the popup shows for `site`: its eased rules, newest first. */
    function forSite(site) {
      return Object.values(state.eased).filter((e) => e.site === site).sort((a, b) => b.at - a.at)
        .map((e) => ({host: e.host, list: e.list, at: e.at, until: e.until, why: e.why}));
    }

    return {KEY, loaded, observe, signal, tick, again, forSite, compile: (opts) => compile(state, opts), state: () => state};
  }

  const api = {KEY, EASE_AT, EASE_DAYS, EVIDENCE_DAYS, EASE_PRIORITY, BREAKING_TYPES, createState, cleanState, charge, blockAgain, expire, compile, create};
  root.EGWorkerEasing = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
