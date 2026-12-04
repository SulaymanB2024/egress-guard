/* Chrome adapter (MV3 service worker). Chrome has no blocking webRequest, so every decision is a
 * declarativeNetRequest rule: built-in lists ship as static rulesets (compiled at build time),
 * user rules and exceptions are compiled by core/dnr.js into dynamic rules, and "continue once"
 * from the warning page is a session rule. This file only translates browser data.
 * The service worker can stop at any time; anything needed later lives in chrome.storage. */
(function (root) {
  "use strict";
  const C = root.chrome;
  const {RuleStore} = root.EGStore;
  const dnr = root.EGDnr;
  const hosts = root.EGHosts;
  const rulesApi = root.EGRules;
  const LISTS = root.EGLists || {lists: {}};
  const KEY = "egressGuard";
  const ALARM = "eg-expiry";
  const MAX_LOG = 100;
  const MAX_PATH = 256;             // characters of a blocked request's path kept in the per-tab log
  const CONTINUE_MINUTES = 10;
  const CONTINUE_BASE = 100000;   // session rule ids for "continue once"
  // The extension's own origin. Not runtime.getURL(): with use_dynamic_url (warning.html is web-accessible only by a
  // per-session URL, so sites cannot detect the extension) getURL returns that dynamic origin, while our own pages
  // (popup, warning page after the DNR redirect) still run at the fixed-id origin.
  const OWN = `chrome-extension://${C.runtime.id}/`;
  const EXCEPTION_MINUTES_MAX = rulesApi.MAX_EXCEPTION_MINUTES;
  // Optional profile controls have their own saved-intent/readback controller.
  // They must remain recoverable when the unrelated DNR queue is stalled.
  const browserPrivacy = root.EGBrowserPrivacy ? root.EGBrowserPrivacy.createController(C) : null;
  if (browserPrivacy) browserPrivacy.ready.catch(() => {});
  const hardeningApi = root.EGPrivacyHardening || null;

  // ---- learning layer (docs/learning-system.md) -----------------------------------------------------------------
  // webRequest is read-only in MV3: the worker watches what Chrome actually sends and learns from it in the background.
  // Observed with onSendHeaders and onErrorOccurred and no extra info, so Chrome hands the worker only the URL, type and
  // initiator of each request. Nothing here scores a request: each request costs a few map lookups and counter updates.
  //   core/learner.js       third parties that receive an identifier on three sites (Privacy Badger's rule, on identifiers)
  //   core/decorations.js   query parameters that carry a person's id across sites (PURL)
  //   core/fp-cookies.js    first-party cookies whose values leave in third-party requests (CookieGraph-lite)
  //   core/learned-urls.js  addresses the offline classifier flagged (learn/browser_classifier.py, compiled at build time)
  //   core/tiers.js         when each learned decision may act: shadow, then strip, then block; demoted on breakage
  //   core/telemetry.js     daily aggregates and feedback, posted to the local guard's learning store
  // The identifying-cookie evidence comes from Chrome's cookie store, looked up once per party and cached, not from each
  // request's Cookie header: reading headers needs `extraHeaders`, which routes every request's headers through the
  // extension (tests/browser/learner-perf.mjs measures the difference).
  const learnerApi = root.EGLearner || null;
  const tiersApi = root.EGTiers || null, telemetryApi = root.EGTelemetry || null;
  const decoApi = root.EGDecorations || null, fpApi = root.EGFpCookies || null;
  const LEARNED_URLS = root.EGLearnedUrls && Array.isArray(root.EGLearnedUrls.entries) ? root.EGLearnedUrls : {entries: [], rulesets: {}};
  const LEARNER_KEY = "egressGuardLearner", LEARNING_KEY = "egressGuardLearning", AGG_KEY = "learnAggregate";
  const LEARNED_BASE = 800000;      // dynamic rule ids: learned parties
  const DECORATION_BASE = 810000;   // learned link decorations
  const URL_OVERRIDE_BASE = 820000; // classifier addresses lifted on some sites (their static rule is switched off)
  const COOKIE_TTL = 5 * 60000, JAR_TTL = 10 * 60000, MAX_MEMO = 4000;
  const LEARN_ALARM = "eg-learn", LEARN_MINUTES = 5;
  const EMAIL_DIRECT = new Set(["ses", "substack", "mandrill"]);   // email click trackers that carry the destination
  // The local guard's learning endpoint: the reserved name only the system proxy answers (CSP connect-src names it).
  const LEARN_URL = "http://egress-guard.invalid/learn";
  // The name resolves nowhere, so whatever proxy Chrome uses answers it. Batches go out only when that proxy says it is
  // the local guard: a different system proxy (a company's, say) never receives what this browser learned.
  const HEALTH_URL = "http://egress-guard.invalid/health";
  const BLOCK_WINDOW = 10 * 60000, RELOAD_WINDOW = 5000, MAX_SITE_BLOCKS = 32, MAX_BLOCK_SITES = 300;
  const tabTop = new Map();         // tabId -> registrable domain of the top-level page
  const siteMemo = new Map();       // host -> registrable domain (PSL lookups are the hot path's main cost)
  const partyCookie = new Map();    // party -> {at, value: boolean | Promise<boolean>}
  const jarSeen = new Map();        // site -> when its first-party cookies were last indexed
  const pages = new Map();          // tabId -> {site, decorations: Map(hash -> name), fired: Set(keys), blocks: [{host, at}], prev}
  const navFired = new Map();       // tabId -> decision keys a navigation's address fired (before Chrome rewrote it)
  const matchedCategory = new Map();// requestId -> list that blocked it (onRuleMatchedDebug, unpacked builds)
  const urlIndex = new Map(LEARNED_URLS.entries.filter((e) => e && typeof e.host === "string" && typeof e.path === "string")
    .map((e) => [e.host + e.path, {id: e.id, key: `url:${e.host}${e.path}`, max: e.max === "T2" ? "T2" : "T1"}]));
  const fpMemory = fpApi ? fpApi.createMemory() : null;
  let learnerState = null, learnerTimer = null;
  let learning = null, learningTimer = null;   // {tiers, decorations, fpCookies}
  let agg = telemetryApi ? telemetryApi.create() : null, siteBlocks = {}, aggTimer = null;
  const learnerLoaded = !learnerApi ? Promise.resolve(null) : C.storage.local.get([LEARNER_KEY, LEARNING_KEY]).then((stored) => {
    learnerState = learnerApi.validState(stored[LEARNER_KEY]);
    learnerApi.prune(learnerState);
    const saved = stored[LEARNING_KEY] || {};
    learning = {tiers: tiersApi ? tiersApi.validState(saved.tiers) : null, decorations: decoApi ? decoApi.validState(saved.decorations) : null,
      fpCookies: fpApi ? fpApi.validState(saved.fpCookies) : null};
    if (tiersApi) {
      tiersApi.prune(learning.tiers);
      // Parties learned before tiers existed start in shadow; their clock started when they were learned.
      for (const {party, action, learnedAt} of learnerApi.learned(learnerState)) {
        const key = tiersApi.keyOf("party", party);
        if (!tiersApi.get(learning.tiers, key)) tiersApi.propose(learning.tiers, {kind: "party", subject: party, max: action === "block" ? "T2" : "T1", now: learnedAt});
      }
      for (const [subject, entry] of urlIndex) if (!tiersApi.get(learning.tiers, entry.key)) tiersApi.propose(learning.tiers, {kind: "url", subject, max: entry.max});
    }
    if (decoApi) decoApi.prune(learning.decorations);
    if (fpApi) fpApi.prune(learning.fpCookies);
    return learnerState;
  }, () => {
    learnerState = learnerApi.createState();
    learning = {tiers: tiersApi ? tiersApi.createState() : null, decorations: decoApi ? decoApi.createState() : null, fpCookies: fpApi ? fpApi.createState() : null};
    return learnerState;
  });
  const aggLoaded = !telemetryApi ? Promise.resolve() : C.storage.session.get(AGG_KEY).then((stored) => {
    const saved = stored[AGG_KEY];
    if (!saved || saved.schema !== 1) return;
    if (saved.agg && saved.agg.day === agg.day) {
      for (const r of (saved.agg.rows || []).slice(0, 6000)) if (r && r.site && r.party && !agg.rows.has(`${r.site}\u0000${r.party}`)) agg.rows.set(`${r.site}\u0000${r.party}`, r);
      agg.feedback.push(...(saved.agg.feedback || []).slice(0, 500));
    }
    if (saved.siteBlocks && typeof saved.siteBlocks === "object") siteBlocks = {...saved.siteBlocks, ...siteBlocks};
  }).catch(() => {});
  function saveLearner(now) {
    if (learnerTimer && !now) return;
    clearTimeout(learnerTimer);
    learnerTimer = setTimeout(() => { learnerTimer = null; C.storage.local.set({[LEARNER_KEY]: learnerState, [LEARNING_KEY]: learning}).catch(() => {}); }, now ? 0 : 15000);
  }
  // The aggregate outlives a stopped worker in session storage (memory only; never written to disk).
  function saveAggSoon() {
    if (aggTimer) return;
    aggTimer = setTimeout(() => {
      aggTimer = null;
      C.storage.session.set({[AGG_KEY]: {schema: 1, agg: {day: agg.day, rows: [...agg.rows.values()], feedback: agg.feedback}, siteBlocks}}).catch(() => {});
    }, 10000);
  }
  const learningOn = () => Boolean(learnerState && !learnerState.off);
  // This week's results for the popup (core/weekly.js): counts per local day, no sites, kept in this profile only.
  // Written on each count: these are rare (a cookie prompt, an email link) and must survive a stopped worker.
  const weeklyApi = root.EGWeekly || null, WEEK_KEY = "egressGuardWeek";
  let week = weeklyApi ? weeklyApi.create() : null;
  const weekLoaded = !weeklyApi ? Promise.resolve() : C.storage.local.get(WEEK_KEY).then((stored) => { week = weeklyApi.clean(stored[WEEK_KEY]); }, () => {});
  function countWeek(name) {
    if (!weeklyApi) return;
    weekLoaded.then(() => { if (weeklyApi.add(week, name)) C.storage.local.set({[WEEK_KEY]: week}).catch(() => {}); });
  }
  const weekTotals = async () => (weeklyApi ? (await weekLoaded, weeklyApi.totals(week)) : null);
  function siteOfHost(name) {
    let site = siteMemo.get(name);
    if (site === undefined) {
      if (siteMemo.size >= MAX_MEMO) siteMemo.clear();
      const host = hosts.normalizeHost(name);
      site = (host && hosts.siteOf(host)) || null;
      siteMemo.set(name, site);
    }
    return site;
  }
  const siteOfUrl = (value) => { try { return siteOfHost(new URL(value).hostname); } catch { return null; } };
  /** Does the party hold an identifying cookie that Chrome sends to it in third-party requests? Cached per party. */
  function partyCookieEvidence(party, now) {
    const known = partyCookie.get(party);
    if (known && now - known.at < COOKIE_TTL) return known.value;
    if (partyCookie.size >= MAX_MEMO) partyCookie.clear();
    const value = C.cookies && C.cookies.getAll
      ? C.cookies.getAll({domain: party}).then((jar) => learnerApi.cookiesIdentify(jar), () => false)
      : Promise.resolve(false);
    const entry = {at: now, value};
    partyCookie.set(party, entry);
    value.then((found) => { if (partyCookie.get(party) === entry) entry.value = found; });
    return value;
  }
  /** A decision fired on `site` (in shadow, or acting): counted, remembered for breakage on this page, reported. */
  function fired(key, site, tabId, party, now) {
    if (!tiersApi || !learning) return null;
    const tier = tiersApi.fire(learning.tiers, key, site, now);
    if (!tier) return null;
    const page = pages.get(tabId);
    if (page) page.fired.add(key);
    if (agg && learningOn()) telemetryApi.decision(agg, {site, party, kind: key.slice(0, key.indexOf(":")), tier, now});
    saveLearner(false);
    return tier;
  }
  /** Propose a newly learned decision in shadow and say so to the store's caller (the next policy pass compiles it). */
  function propose(kind, subject, max, now) {
    if (!tiersApi || !learning) return;
    tiersApi.propose(learning.tiers, {kind, subject, max, now});
    saveLearner(true);
  }
  function learnRecord(top, party, type, cookie, ids, url, now) {
    const hit = learnerApi.observe(learnerState, {site: top, party, type, now, cookie, ids});
    if (hit) {
      const p = learnerState.parties[hit];
      propose("party", hit, p.action === "block" ? "T2" : "T1", now);
      sync().catch(() => {});
    } else saveLearner(false);
    if (agg) telemetryApi.request(agg, {site: top, party, type, host: url.hostname, path: url.pathname, qnames: url.search ? [...url.searchParams.keys()] : [], ids: ids.length, cookie, now});
  }
  /** Index a site's script-readable first-party cookies (for CookieGraph-lite), at most once per JAR_TTL. */
  function indexJar(site, now) {
    if (!fpApi || !C.cookies || !C.cookies.getAll || now - (jarSeen.get(site) || 0) < JAR_TTL) return;
    if (jarSeen.size >= MAX_MEMO) jarSeen.clear();
    jarSeen.set(site, now);
    C.cookies.getAll({domain: site}).then((jar) => {
      for (const c of jar.slice(0, 200)) {
        if (c.partitionKey || siteOfHost(c.domain.replace(/^\./, "")) !== site) continue;
        fpApi.noteCookie(fpMemory, {site, name: c.name, value: c.value, domain: c.domain, httpOnly: c.httpOnly});
      }
    }, () => {});
  }
  function observeNavigation(d, url, site, now) {
    const prev = pages.get(d.tabId);
    const page = {site, at: now, decorations: new Map(), fired: new Set(navFired.get(d.tabId) || []), blocks: [],
      prev: prev ? {blocks: prev.blocks, fired: prev.fired, site: prev.site} : null};
    navFired.delete(d.tabId);
    pages.set(d.tabId, page);
    if (!learningOn()) return;
    indexJar(site, now);
    if (!decoApi) return;
    const found = decoApi.candidates(url);
    if (!found.length) return;
    for (const {name, key} of found) page.decorations.set(key, name);
    const from = d.initiator ? siteOfUrl(d.initiator) : null;
    for (const name of decoApi.observeNavigation(learning.decorations, {from, to: site, found, now})) propose("param", name, "T1", now);
    saveLearner(false);
  }
  /** The learned address a request falls under: host or registrable domain, with its exact path or as a whole host. */
  const learnedUrl = (url, party) => urlIndex.get(url.hostname + url.pathname) || urlIndex.get(party + url.pathname) ||
    urlIndex.get(url.hostname) || urlIndex.get(party) || null;
  /** Every request that left the browser for a page in a tab. */
  function observeRequest(d) {
    if (!Number.isInteger(d.tabId) || d.tabId < 0) return;
    let url;
    try { url = new URL(d.url); } catch { return; }
    const party = siteOfHost(url.hostname);
    if (!party) return;
    const now = Date.now();
    if (d.type === "main_frame") { tabTop.set(d.tabId, party); observeNavigation(d, url, party, now); return; }
    let top = tabTop.get(d.tabId);
    if (!top && d.initiator) top = siteOfUrl(d.initiator);
    if (!top || top === party) return;
    // Learned decisions that would act (shadow) or act without blocking (strip) on this request.
    if (learning && learning.tiers.decisions[`party:${party}`]) fired(`party:${party}`, top, d.tabId, party, now);
    if (urlIndex.size) { const u = learnedUrl(url, party); if (u) fired(u.key, top, d.tabId, party, now); }
    if (!learningOn()) return;
    const ids = learnerApi.queryIdentifiers(url);
    if (url.search) {
      // CookieGraph-lite: a first-party cookie's value leaving for this third party.
      if (fpApi) {
        for (const name of fpApi.matches(fpMemory, top, fpApi.queryValues(url))) {
          const learnedName = fpApi.observeFlow(learning.fpCookies, {site: top, name, party, now});
          if (learnedName) propose("cookie", learnedName, "T1", now);
          saveLearner(false);
        }
      }
      // PURL: an identifier that arrived in this page's address, passed on to a third party.
      const page = pages.get(d.tabId);
      if (decoApi && page && page.decorations.size && ids.length) {
        for (const value of ids) {
          const name = page.decorations.get(learnerApi.hash(value));
          if (!name) continue;
          const learnedName = decoApi.observeFlow(learning.decorations, {site: top, name, now});
          if (learnedName) propose("param", learnedName, "T1", now);
          saveLearner(false);
        }
      }
    }
    const cookie = partyCookieEvidence(party, now);
    if (typeof cookie === "boolean") learnRecord(top, party, d.type, cookie, ids, url, now);
    else cookie.then((found) => { if (learningOn()) learnRecord(top, party, d.type, found, ids, url, now); });
    saveAggSoon();
  }
  /** A request a rule blocked (Chrome reports it as net::ERR_BLOCKED_BY_CLIENT). */
  function observeBlocked(d) {
    if (d.error !== "net::ERR_BLOCKED_BY_CLIENT" || !Number.isInteger(d.tabId) || d.tabId < 0) return;
    let url;
    try { url = new URL(d.url); } catch { return; }
    const party = siteOfHost(url.hostname);
    if (!party || d.type === "main_frame") return;
    const top = tabTop.get(d.tabId) || (d.initiator ? siteOfUrl(d.initiator) : null);
    if (!top) return;
    const now = Date.now(), category = matchedCategory.get(d.requestId) || "unknown";
    matchedCategory.delete(d.requestId);
    const page = pages.get(d.tabId);
    if (page && page.blocks.length < 64) page.blocks.push({host: url.hostname, at: now});
    let list = siteBlocks[top];
    if (!list) {
      list = siteBlocks[top] = [];
      const sites = Object.keys(siteBlocks);
      if (sites.length > MAX_BLOCK_SITES) for (const s of sites.slice(0, sites.length - MAX_BLOCK_SITES)) delete siteBlocks[s];
    }
    list.push({host: url.hostname, at: now});
    if (list.length > MAX_SITE_BLOCKS) list.splice(0, list.length - MAX_SITE_BLOCKS);
    if (top !== party) {
      if (learning && learning.tiers.decisions[`party:${party}`] && (category === "learned" || category === "unknown")) fired(`party:${party}`, top, d.tabId, party, now);
      const u = urlIndex.size ? learnedUrl(url, party) : null;
      if (u) fired(u.key, top, d.tabId, party, now);
      if (agg && learningOn()) telemetryApi.blocked(agg, {site: top, party, type: d.type, category, host: url.hostname, path: url.pathname, now});
    }
    saveAggSoon();
  }
  /** Blocks on `site` within BLOCK_WINDOW: the hosts a pause, Relaxed or exception there may be about. */
  function recentBlocks(site, now = Date.now()) {
    return (siteBlocks[site] || []).filter((b) => now - b.at <= BLOCK_WINDOW);
  }
  /**
   * A breakage signal on `site`: reported to the store (one feedback event per host involved) and held against the learned
   * decisions that fired there (core/tiers.js). Recompiles the policy when a decision stops acting somewhere.
   */
  function breakageSignal(site, signal, {hosts: involved = [], keys = null, detail = null} = {}) {
    if (!site) return;
    if (agg) {
      for (const host of [...new Set(involved)].slice(0, 8)) telemetryApi.feedback(agg, {host, signal, site, detail});
      saveAggSoon();
    }
    if (!tiersApi || !learning) return;
    const changes = tiersApi.breakage(learning.tiers, {site, keys, signal});
    if (!changes.length) return;
    saveLearner(true);
    const acting = changes.some((c) => c.action === "demote" ? c.from !== "T0" : c.tier !== "T0");
    if (acting) sync().catch(() => {});
  }
  async function localGuardAnswers() {
    try {
      const reply = await fetch(HEALTH_URL, {credentials: "omit", cache: "no-store", redirect: "error"});
      const body = await reply.json();
      return Boolean(body && body.guard === "egress-guard");
    } catch { return false; }
  }
  /** Send what has been collected to the local guard. Nobody answering (no proxy, an older guard) drops the batch. */
  async function flushTelemetry(now = Date.now()) {
    if (!agg) return {sent: 0};
    await aggLoaded;
    if (tiersApi && learning && learningOn()) telemetryApi.snapshot(agg, tiersApi.counts(learning.tiers), now);
    const old = agg;
    if (telemetryApi.stale(agg, now)) agg = telemetryApi.create(now);
    let sent = 0;
    const local = await localGuardAnswers();
    for (let i = 0; local && i < 8; i++) {
      const body = telemetryApi.drain(old);
      if (!body) break;
      try {
        const reply = await fetch(LEARN_URL, {method: "POST", body, credentials: "omit", cache: "no-store", redirect: "error",
          headers: {"content-type": "application/json"}});
        if (!reply.ok) break;
        sent++;
      } catch { break; }
    }
    // Whatever did not go out is dropped: the store is a convenience, never a queue that grows while the guard is away.
    if (old === agg) { agg.rows.clear(); agg.feedback.length = 0; }
    await C.storage.session.set({[AGG_KEY]: {schema: 1, agg: {day: agg.day, rows: [...agg.rows.values()], feedback: agg.feedback}, siteBlocks}}).catch(() => {});
    return {sent};
  }
  /** The periodic pass: promote decisions that earned it, send telemetry, keep state small. */
  async function learningTick(now = Date.now()) {
    await learnerLoaded;
    if (tiersApi && learning) {
      const changes = tiersApi.tick(learning.tiers, now);
      if (changes.length) { saveLearner(true); await sync().catch(() => {}); }
    }
    return flushTelemetry(now);
  }
  if (learnerApi && C.webRequest && C.webRequest.onSendHeaders) {
    C.webRequest.onSendHeaders.addListener((d) => { if (learnerState) observeRequest(d); else learnerLoaded.then(() => observeRequest(d)).catch(() => {}); },
      {urls: ["http://*/*", "https://*/*"]});
    if (C.webRequest.onErrorOccurred) C.webRequest.onErrorOccurred.addListener((d) => {
      if (learnerState) observeBlocked(d); else learnerLoaded.then(() => observeBlocked(d)).catch(() => {});
    }, {urls: ["http://*/*", "https://*/*"]});
    if (C.tabs && C.tabs.onRemoved) C.tabs.onRemoved.addListener((tabId) => { tabTop.delete(tabId); pages.delete(tabId); navFired.delete(tabId); });
  }
  if (C.webNavigation && (decoApi || tiersApi)) {
    // The address a navigation started with, before Chrome's rules rewrote it: which learned decorations it carries.
    if (C.webNavigation.onBeforeNavigate) C.webNavigation.onBeforeNavigate.addListener((d) => {
      if (d.frameId !== 0 || !learning || !Number.isInteger(d.tabId) || d.tabId < 0) return;
      let url;
      try { url = new URL(d.url); } catch { return; }
      if (!url.search) return;
      const site = siteOfHost(url.hostname), now = Date.now(), keys = [];
      for (const name of new Set(url.searchParams.keys())) {
        const key = `param:${name}`;
        if (learning.tiers.decisions[key] && fired(key, site, -1, site, now)) keys.push(key);
      }
      if (keys.length) navFired.set(d.tabId, keys);
    }, {url: [{schemes: ["http", "https"]}]});
    // A reload within RELOAD_WINDOW of a block on the page it reloads: the page probably broke.
    if (C.webNavigation.onCommitted) C.webNavigation.onCommitted.addListener((d) => {
      if (d.frameId !== 0 || d.transitionType !== "reload") return;
      const page = pages.get(d.tabId), prev = page && page.prev;
      if (!prev || !prev.site) return;
      const now = Date.now(), recent = prev.blocks.filter((b) => now - b.at <= RELOAD_WINDOW);
      page.prev = null;
      if (!recent.length) return;
      learnerLoaded.then(() => breakageSignal(prev.site, "reload_after_block", {hosts: recent.map((b) => b.host), keys: prev.fired.size ? [...prev.fired] : null,
        detail: `reload ${Math.round((now - recent[recent.length - 1].at) / 100) / 10} s after a block`})).catch(() => {});
    }, {url: [{schemes: ["http", "https"]}]});
  }
  if (C.alarms) {
    C.alarms.get(LEARN_ALARM).then((existing) => {
      if (!existing) C.alarms.create(LEARN_ALARM, {delayInMinutes: LEARN_MINUTES, periodInMinutes: LEARN_MINUTES});
    }).catch(() => {});
  }
  /** Learned decisions for the popup, in plain states: watching (shadow), acting, stopped (demoted or undone). */
  function decisionState(kind, subject) {
    const d = tiersApi && learning ? tiersApi.get(learning.tiers, tiersApi.keyOf(kind, subject)) : null;
    if (!d) return {state: "watching", tier: "T0", off: 0};
    return {state: d.undone ? "allowed" : d.demoted ? "stopped" : d.tier === "T0" ? "watching" : "acting", tier: d.tier, off: d.off.length};
  }

  // ---- cookie consent: never more than what is necessary ----
  // vendor/autoconsent (DuckDuckGo, MPL-2.0, unmodified) finds the consent prompt in each frame and runs its reject steps.
  // This worker answers it with rules and an opt-out-only config (never optIn; heuristicMode "reject", never the tiers that
  // click acknowledge or accept), runs its page snippets, and then reads back what the site actually stored
  // (core/consent-verify.js), after a prompt and on every page load. A stored acceptance, including an old one or a site's
  // default for US visitors, is rewritten to necessary-only where the tool's record allows it, or removed so the prompt
  // returns and is rejected. consent-guard.js cancels scripted accept clicks inside prompts. Pause turns all of it off.
  const AC = root.EGAutoconsent || null;
  const consentVerify = root.EGConsentVerify || null;
  const CONSENT_KEY = "egressGuardConsent";        // storage.local {off: true} only when the user switched it off
  const CONSENT_TYPES = new Set(["init", "eval", "cmpDetected", "popupFound", "optOutResult", "optInResult", "selfTestResult",
    "autoconsentDone", "autoconsentError", "report", "visualDelay", "eg-consent-veto"]);
  const CONSENT_CONFIG = Object.freeze({autoAction: "optOut", enablePrehide: true, enableCosmeticRules: true, enableGeneratedRules: true,
    enablePopupMutationObserver: true, detectRetries: 20, isMainWorld: false, prehideTimeout: 2000, heuristicMode: "reject",
    logs: {lifecycle: false, rulesteps: false, detectionsteps: false, evals: false, errors: false, messages: false, waits: false}});
  let consentRules = null, consentPrefs = null;
  async function consentOn() {
    if (!consentPrefs) consentPrefs = C.storage.local.get(CONSENT_KEY).then((r) => r[CONSENT_KEY] || {}, () => ({}));
    return !(await consentPrefs).off;
  }
  const consentKey = (tabId) => `consent:${tabId}`;
  async function tabConsent(tabId) { return (await C.storage.session.get(consentKey(tabId)).catch(() => ({})))[consentKey(tabId)] || null; }
  async function noteConsent(tabId, change) {
    const current = (await tabConsent(tabId)) || {};
    await C.storage.session.set({[consentKey(tabId)]: {...current, ...change, at: Date.now()}}).catch(() => {});
  }
  const verifyTimers = new Map();
  function scheduleVerify(tabId, delay) {
    clearTimeout(verifyTimers.get(tabId));
    verifyTimers.set(tabId, setTimeout(() => { verifyTimers.delete(tabId); verifyConsent(tabId).catch(() => {}); }, delay));
  }
  if (C.tabs && C.tabs.onRemoved) C.tabs.onRemoved.addListener((tabId) => {
    clearTimeout(verifyTimers.get(tabId)); verifyTimers.delete(tabId);
    C.storage.session.remove(consentKey(tabId)).catch(() => {});
  });

  async function consentHandle(msg, sender) {
    if (sender.id !== C.runtime.id || !sender.tab || !Number.isInteger(sender.tab.id)) return {};
    const tabId = sender.tab.id, frameId = Number.isInteger(sender.frameId) ? sender.frameId : 0;
    const url = sender.url || (sender.origin ? `${sender.origin}/` : "");
    const reply = (m) => C.tabs.sendMessage(tabId, m, {frameId}).catch(() => {});
    switch (msg.type) {
      case "init": {
        await ready;
        const host = hosts.hostOfUrl(url), site = host && hosts.siteOf(host);
        const enabled = Boolean(AC && site && await consentOn() && !pausedUntil(site));
        if (frameId === 0) {
          await C.storage.session.set({[consentKey(tabId)]: {url, site, state: enabled ? "watching" : "off", at: Date.now()}}).catch(() => {});
          if (enabled) scheduleVerify(tabId, 4000);   // audit a choice stored on an earlier visit, prompt or not
        }
        let rules = {autoconsent: []};
        if (enabled) {
          if (!consentRules) consentRules = fetch(OWN + "vendor/autoconsent/compact-rules.json").then((r) => r.json());
          try { rules = {autoconsent: [], compact: AC.filterCompactRules(await consentRules, {url, mainFrame: frameId === 0})}; }
          catch { consentRules = null; }
        }
        reply({type: "initResp", rules, config: {...CONSENT_CONFIG, enabled: enabled && Boolean(rules.compact)}});
        return {};
      }
      case "eval": {
        const fn = AC && AC.evalSnippets && AC.evalSnippets[msg.snippetId];
        let result = false;
        if (typeof fn === "function") {
          try {
            const [out] = await C.scripting.executeScript({target: {tabId, frameIds: [frameId]}, world: "MAIN", func: fn});
            result = out ? out.result : false;
          } catch { result = false; }
        }
        reply({type: "evalResp", id: msg.id, result});
        return {};
      }
      case "popupFound":
        await noteConsent(tabId, {cmp: String(msg.cmp || "").slice(0, 60), state: "prompt"});
        return {};
      case "optOutResult":
        await noteConsent(tabId, {state: msg.result ? "rejected" : "failed", ...(msg.result && msg.scheduleSelfTest ? {selfTestFrame: frameId} : {})});
        consentOutcome(url, msg.result ? "rejected" : "reject_failed");
        if (msg.result) countWeek("consent_rejected");
        return {};
      case "autoconsentDone": {
        const entry = (await tabConsent(tabId)) || {};
        await noteConsent(tabId, {cmp: String(msg.cmp || entry.cmp || "").slice(0, 60), state: msg.isCosmetic ? "hidden" : "rejected"});
        if (Number.isInteger(entry.selfTestFrame)) C.tabs.sendMessage(tabId, {type: "selfTest"}, {frameId: entry.selfTestFrame}).catch(() => {});
        scheduleVerify(tabId, 1500);
        return {};
      }
      case "selfTestResult": await noteConsent(tabId, {selfTest: Boolean(msg.result)}); return {};
      case "autoconsentError": await noteConsent(tabId, {error: true}); return {};
      case "eg-consent-veto": {
        const entry = (await tabConsent(tabId)) || {};
        await noteConsent(tabId, {vetoes: (entry.vetoes || 0) + 1});
        consentOutcome(url, "accept_vetoed");
        return {};
      }
      default: return {};   // report, cmpDetected, visualDelay, optInResult
    }
  }

  /** A consent outcome for the learning store, on the site's own row. */
  function consentOutcome(url, outcome) {
    const site = typeof url === "string" ? siteOfUrl(url) : null;
    if (!site || !agg || !learningOn()) return;
    telemetryApi.consent(agg, {site, outcome});
    saveAggSoon();
  }
  async function verifyConsent(tabId) {
    const entry = await tabConsent(tabId);
    if (!consentVerify || !entry || !hosts.hostOfUrl(entry.url)) return;
    const jar = await C.cookies.getAll({url: entry.url}).catch(() => []);
    const cookies = Object.fromEntries(jar.map((c) => [c.name, c.value]));
    let storage = {};
    try {
      const [out] = await C.scripting.executeScript({target: {tabId, frameIds: [0]}, args: [consentVerify.STORAGE_KEYS], func: (keys) => {
        const found = {};
        for (const key of keys) { try { const v = localStorage.getItem(key); if (v) found[key] = v.slice(0, 8192); } catch { /* storage blocked */ } }
        return found;
      }});
      storage = (out && out.result) || {};
    } catch { /* the page navigated or cannot be scripted */ }
    const verdict = consentVerify.verdict(cookies, storage);
    let fixed = 0;
    if (verdict.state === "accepted" && await consentOn() && !pausedUntil(entry.site)) {
      for (const fix of verdict.fixes) {
        if (fix.op === "remove-storage") {
          await C.scripting.executeScript({target: {tabId, frameIds: [0]}, args: [fix.key], func: (key) => { try { localStorage.removeItem(key); } catch { /* blocked */ } }})
            .then(() => fixed++, () => {});
          continue;
        }
        for (const c of jar.filter((x) => x.name === fix.name)) {
          const where = `http${c.secure ? "s" : ""}://${c.domain.replace(/^\./, "")}${c.path}`;
          const done = fix.op === "set-cookie"
            ? C.cookies.set({url: where, name: c.name, value: fix.value, path: c.path, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite,
              storeId: c.storeId, ...(c.hostOnly ? {} : {domain: c.domain}), ...(c.session ? {} : {expirationDate: c.expirationDate})})
            : C.cookies.remove({url: where, name: c.name, storeId: c.storeId});
          await done.then(() => fixed++, () => {});
        }
      }
    }
    // Counted once per answered prompt: verification also runs on every later page load, where nothing was answered.
    const confirmed = verdict.state === "rejected" && entry.state === "rejected" && !entry.confirmed;
    await noteConsent(tabId, {verified: verdict.state, tools: verdict.tools.map((t) => `${t.tool}: ${t.state}`).slice(0, 6), fixed, ...(confirmed ? {confirmed: true} : {})});
    if (confirmed) countWeek("consent_confirmed");
    if (fixed) countWeek("consent_corrected");
    if (verdict.state === "accepted" || verdict.state === "rejected") consentOutcome(entry.url, verdict.state === "accepted" ? (fixed ? "stored_accept_fixed" : "stored_accept_left") : `stored_${verdict.state}`);
  }

  const store = new RuleStore({persist: {
    load: async () => (await C.storage.local.get(KEY))[KEY],
    save: (value) => C.storage.local.set({[KEY]: value}),
  }});
  let sources = {};                 // dynamic rule id -> store id
  let allowIds = new Set();         // dynamic rule ids whose action is allow
  // Sites where the built-in ad-slot hiding is switched off (popup). Only validated site names are kept.
  const GENERIC_KEY = "egressGuardGenericOff";
  const MAX_GENERIC_OFF = 500;
  let genericOff = new Set();
  async function loadGenericOff() {
    const stored = (await C.storage.local.get(GENERIC_KEY))[GENERIC_KEY];
    genericOff = new Set((Array.isArray(stored) ? stored : []).filter((s) => hosts.siteOf(s) === s).slice(0, MAX_GENERIC_OFF));
  }
  // Site modes (Relaxed / Standard / Strict / No scripts / Isolation) and the hosts allowed under Strict. Validated on
  // load and on every change; compiled into dynamic rules by dnr.compileModes.
  const MODES_KEY = "egressGuardModes";
  const MAX_MODE_SITES = 2000, MAX_ALLOWED_HOSTS = 50;
  let modes = {defaultMode: "standard", sites: {}, allowHosts: {}, cleanOff: [], scannedDirect: false};
  let modeKinds = {};               // dynamic rule id -> popup category (or null)
  let decorationIds = new Set();    // dynamic rule ids that cut learned link decorations
  function cleanModes(value) {
    const out = {defaultMode: value && value.defaultMode === "strict" ? "strict" : "standard", sites: {}, allowHosts: {}, cleanOff: [], scannedDirect: false};
    // "Always open scanned links directly": off unless the user switched it on.
    out.scannedDirect = Boolean(value && value.scannedDirect === true);
    const off = value && Array.isArray(value.cleanOff) ? value.cleanOff : [];
    out.cleanOff = [...new Set(off.filter((s) => hosts.siteOf(s) === s && hosts.canScopeSite(s)))].slice(0, MAX_MODE_SITES).sort();
    const sites = value && typeof value.sites === "object" && value.sites ? value.sites : {};
    for (const [site, mode] of Object.entries(sites).slice(0, MAX_MODE_SITES)) {
      if (hosts.siteOf(site) === site && hosts.canScopeSite(site) && dnr.SITE_MODES.includes(mode)) out.sites[site] = mode;
    }
    const allow = value && typeof value.allowHosts === "object" && value.allowHosts ? value.allowHosts : {};
    for (const [site, list] of Object.entries(allow).slice(0, MAX_MODE_SITES)) {
      if (hosts.siteOf(site) !== site || !hosts.canScopeSite(site) || !Array.isArray(list)) continue;
      const names = [...new Set(list.map((h) => hosts.normalizeHost(h)).filter((h) => h && !hosts.isSuffixLike(h)))].slice(0, MAX_ALLOWED_HOSTS).sort();
      if (names.length) out.allowHosts[site] = names;
    }
    return out;
  }
  let savedModes = JSON.parse(JSON.stringify(modes));
  async function loadModes() {
    const raw = (await C.storage.local.get(MODES_KEY))[MODES_KEY];
    modes = cleanModes(raw);
    if (raw && (raw.schema !== 2 || raw.scope !== "top-level-psl-v2" || raw.psl !== hosts.psl.sha256)) {
      modes.sites = Object.fromEntries(Object.entries(modes.sites).filter(([, mode]) => ["strict", "noscript", "isolated"].includes(mode)));
      modes.allowHosts = {}; modes.cleanOff = [];
      policy.warnings.push("Legacy relaxed modes, cleaning exemptions and host permissions were revoked for the PSL/top-level scope migration.");
    }
    savedModes = clone(modes);
  }
  async function saveModes({clearPauseSite = null} = {}) {
    const next = cleanModes(modes);
    const nextPauses = clearPauseSite ? {...pauses} : null;
    if (nextPauses) delete nextPauses[clearPauseSite];
    try {
      // One saved-intent write for activation and its pause removal. Independently,
      // effectiveModes never permits a pause to replace Isolation, even if old or
      // inconsistent storage contains both entries after recovery.
      await C.storage.local.set({[MODES_KEY]: {...next, schema: 2, scope: "top-level-psl-v2", psl: hosts.psl.sha256},
        ...(nextPauses ? {[PAUSE_KEY]: {schema: 2, scope: "top-level-psl-v2", items: nextPauses}} : {})});
      modes = next; savedModes = clone(next);
      if (nextPauses) { pauses = nextPauses; savedPauses = clone(nextPauses); }
    } catch (error) { modes = clone(savedModes); if (nextPauses) pauses = clone(savedPauses); noteError(error); throw error; }
  }

  // ---- timed per-site pause (popup only) ------------------------------------------------------------------------
  // Pause: for PAUSE_MINUTES the site (registrable domain) runs at Relaxed, with no element hiding and no link or
  // cookie cleaning. It is an overlay on the saved settings, never a change to them, so when it ends (alarm, Resume,
  // or a worker or browser restart after the expiry) the site's own level and settings simply apply again. The threat
  // list, the warning page and the user's block rules are untouched (they sit above Relaxed). Only the popup can start
  // or end it; a running pause cannot be extended. Stored in storage.local as {site: expiresAt}.
  const PAUSE_KEY = "egressGuardPauses";
  const PAUSE_MINUTES = 15, MAX_PAUSES = 50;
  let pauses = {}, savedPauses = {};
  /** Load stored pauses, dropping anything malformed or expired. Returns the sites whose pause ended while asleep. */
  async function loadPauses() {
    const stored = (await C.storage.local.get(PAUSE_KEY))[PAUSE_KEY];
    const now = Date.now();
    const ended = [];
    pauses = {};
    const entries = stored && stored.schema === 2 && stored.scope === "top-level-psl-v2" && stored.items && typeof stored.items === "object" ? stored.items : {};
    for (const [site, until] of Object.entries(entries).slice(0, MAX_PAUSES)) {
      if (hosts.siteOf(site) !== site || !hosts.canScopeSite(site) || !Number.isFinite(until) || until > now + PAUSE_MINUTES * 60000) continue;
      if (until > now) pauses[site] = until; else ended.push(site);
    }
    savedPauses = clone(pauses);
    return ended;
  }
  async function savePauses() {
    try {
      await C.storage.local.set({[PAUSE_KEY]: {schema: 2, scope: "top-level-psl-v2", items: pauses}});
      savedPauses = clone(pauses);
    } catch (error) { pauses = clone(savedPauses); noteError(error); throw error; }
  }
  const requestedPausedUntil = (site) => (site && modes.sites[site] !== "isolated" && pauses[site] > Date.now() ? pauses[site] : null);
  // Applied pauses stay visible until the actual allow is removed, even if its
  // scheduled deadline passed while Chrome slept or rejected a rule update.
  const pausedUntil = (site) => (site && applied && applied.effectiveModes.sites[site] !== "isolated" && applied.pauses[site]) || null;
  /** End pauses whose time has come; returns their sites. */
  async function endPauses(now = Date.now()) {
    const ended = Object.keys(pauses).filter((site) => pauses[site] <= now);
    for (const site of ended) delete pauses[site];
    if (ended.length) await savePauses();
    return ended;
  }
  /** The saved modes with every running pause laid over them: Relaxed, and cleaning off. */
  function effectiveModes() {
    const live = Object.keys(pauses).filter((site) => requestedPausedUntil(site));
    if (!live.length) return modes;
    return {...modes, sites: {...modes.sites, ...Object.fromEntries(live.map((site) => [site, "relaxed"]))},
      cleanOff: [...new Set([...modes.cleanOff, ...live])].sort()};
  }
  const savedModeFor = (site) => (site && modes.sites[site]) || modes.defaultMode;
  const modeFor = (site, topHost = site) => {
    const mode = applied ? ((site && applied.effectiveModes.sites[site]) || applied.effectiveModes.defaultMode) : "unknown";
    return mode === "isolated" && !preparedHostScope(site, topHost) ? "unknown" : mode;
  };
  const cleaningOn = (site) => !(site && applied && applied.effectiveModes.cleanOff.includes(site));
  const isolationSelected = (site, includeApplied = true) => {
    const key = hosts.siteOf(site);
    return Boolean(key && (modes.sites[key] === "isolated" || includeApplied && applied && applied.effectiveModes.sites[key] === "isolated"));
  };
  const crossesIsolation = (site, target, includeApplied = true) => isolationSelected(site, includeApplied) && hosts.isThirdParty(target, site);
  const ISOLATION_REPAIR_ERROR = "Isolation blocks cross-site resources and has no repair exceptions. Choose another site mode explicitly before allowing this resource.";

  // ---- retired: experimental fingerprint noise ----------------------------------------------------------------
  // Removed in 0.3.1: keyed by the frame's own site, it gave third-party frames a stable cross-site value, and its key
  // was reachable by page script. Installs that had it on still hold persistent registrations; they are removed here.
  async function retireNoise() {
    if (!C.scripting || !C.scripting.getRegisteredContentScripts) return;
    const existing = await C.scripting.getRegisteredContentScripts({ids: ["eg-noise", "eg-noise-key"]}).catch(() => []);
    if (existing.length) await C.scripting.unregisterContentScripts({ids: existing.map((x) => x.id)});
  }

  // ---- click-to-load embeds: a session allow for one provider in one tab, ended when the tab navigates ----------
  const EMBED_BASE = 300000;
  function loadEmbed(embedId, tabId, withCookies = false, site = null) {
    return changeGrantsNow((list) => {
      const prior = list.find((e) => e.kind === "embed" && e.tabId === tabId && e.embed === embedId && e.site === site && e.expiresAt > Date.now());
      if (prior && (prior.withCookies || !withCookies)) return list;
      const kept = list.filter((e) => e !== prior);
      return [...kept, {kind: "embed", id: prior ? prior.id : nextGrantId(kept, EMBED_BASE), tabId, embed: embedId,
        withCookies, site, createdAt: Date.now(), expiresAt: Date.now() + EMBED_MS}];
    });
  }

  // ---- "Continue through the scanner": one session allow for one scanner host in one tab ------------------------
  const PASS_BASE = 200000;
  const PASS_MS = 60000;
  function addScannerPass(host, tabId, url = null, unmatched = false, sanitation = null) {
    const tracker = url && (root.EGLinks.scannerOf(url) || root.EGLinks.emailCandidateOf(url));
    return changeGrantsNow((list) => {
      const kept = list.filter((e) => !(e.kind === "pass" && e.tabId === tabId));
      return [...kept, {kind: "pass", id: nextGrantId(kept, PASS_BASE, unmatched ? 3 : 1), tabId, host, ...(tracker && tracker.kind === "tracker" ? {url} : {}),
        ...(unmatched ? {unmatched: true, sanitation} : {}), createdAt: Date.now(), expiresAt: Date.now() + (unmatched ? 15000 : PASS_MS)}];
    });
  }
  function dropPasses(test) { return changeGrants((list) => list.filter((e) => e.kind !== "pass" || !test(e))); }

  // ---- No scripts / Strict: a site's service workers could serve cached pages and scripts that no rule sees ------
  // Switching a site to No scripts or Strict unregisters its service workers and clears its Cache Storage for the
  // origins we can name: the site, www., and every origin of that site open in a tab. Other subdomains that are not
  // open keep theirs until they are visited with the site open, and the popup says so.
  async function clearWorkers(site) {
    if (!C.browsingData || !C.browsingData.remove) return {ok: false, origins: []};
    const origins = new Set(["https:", "http:"].flatMap((scheme) => [`${scheme}//${site}`, `${scheme}//www.${site}`]));
    const tabs = await C.tabs.query({url: ["http://*/*", "https://*/*"]}).catch(() => []);
    for (const t of tabs) {
      let u;
      try { u = new URL(t.url); } catch { continue; }
      if (hosts.siteOf(u.hostname) === site) origins.add(u.origin);
    }
    const list = [...origins].sort();
    await C.browsingData.remove({origins: list}, {serviceWorkers: true, cacheStorage: true});
    return {ok: true, origins: list};
  }
  function dropEmbeds(tabId) { return changeGrants((list) => list.filter((e) => e.kind !== "embed" || e.tabId !== tabId)); }

  // ---- link and cookie cleaning counts (per tab for links, per site for cookies; session storage) ----------
  const counts = {links: new Map(), cookies: new Map()};
  let countTimer = null;
  function bump(kind, key, n = 1) {
    if (key === null || key === undefined) return;
    counts[kind].set(key, (counts[kind].get(key) || 0) + n);
    if (countTimer) return;
    countTimer = setTimeout(() => {
      countTimer = null;
      C.storage.session.set({counts: {links: [...counts.links], cookies: [...counts.cookies].slice(-500)}}).catch(() => {});
    }, 300);
  }
  const countsReady = C.storage.session.get("counts").then((r) => {
    const saved = r.counts || {};
    for (const kind of ["links", "cookies"]) for (const [k, v] of Array.isArray(saved[kind]) ? saved[kind] : []) if (Number.isFinite(v)) counts[kind].set(k, (counts[kind].get(k) || 0) + v);
  }).catch(() => {});

  // ---- tracking cookies (core/cookies.js): removed, or cut to the session, the moment they are set --------------
  const cookieRules = root.EGCookies;
  const cookieUrl = (c) => `http${c.secure ? "s" : ""}:\/\/${c.domain.replace(/^\./, "")}${c.path || "/"}`;
  async function onCookie(change) {
    if (change && change.cookie && typeof change.cookie.domain === "string") partyCookie.delete(siteOfHost(change.cookie.domain.replace(/^\./, "")));
    if (!change || change.removed || !change.cookie || !cookieRules) return;
    const c = change.cookie;
    let action = cookieRules.classify(c.name, c.domain);
    const site = hosts.siteOf(c.domain.replace(/^\./, ""));
    if (!action && fpApi && site && !c.partitionKey) {
      // CookieGraph-lite: index a script-readable first-party cookie; delete a learned tracking cookie once it acts.
      if (!learning) await learnerLoaded;
      // Only cookies of sites open in a tab are first party anywhere; third-party cookie churn must not evict them.
      if (learningOn() && [...tabTop.values()].includes(site)) fpApi.noteCookie(fpMemory, {site, name: c.name, value: c.value, domain: c.domain, httpOnly: c.httpOnly});
      if (fpApi.applies(learning.fpCookies, {name: c.name, site, httpOnly: c.httpOnly})) {
        const tier = fired(tiersApi.keyOf("cookie", c.name), site, -1, (learning.fpCookies.names[c.name] || {}).party || site, Date.now());
        if (tier && tier !== "T0") action = "remove";
      }
    }
    if (!action) return;
    await ready;
    if (!cleaningOn(site)) return;
    const target = {url: cookieUrl(c), name: c.name, storeId: c.storeId, ...(c.partitionKey ? {partitionKey: c.partitionKey} : {})};
    if (action === "remove") {
      await C.cookies.remove(target);
      bump("cookies", site);
    } else if (action === "session" && !c.session) {
      const {expirationDate, hostOnly, session, ...keep} = c;
      await C.cookies.set({...keep, url: target.url, ...(hostOnly ? {domain: undefined} : {})});
      bump("cookies", site);
    }
  }
  if (C.cookies && C.cookies.onChanged) C.cookies.onChanged.addListener((change) => { onCookie(change).catch(() => {}); });

  // ---- "Copy clean link" (context menu) through an offscreen document, so the page never sees the copy ----------
  const MENU = "eg-copy-clean";
  /** The clean form of a link on a page at `fromHost`: a tracker is unwrapped only where the page is that tracker's own
   * site (core/links.js allowedFrom); a mail scanner's link is never changed, not even its parameters. */
  function cleanLink(href, fromHost = null) {
    const L = root.EGLinks;
    if (L && L.scannerOf(href)) return href;
    let out = href;
    if (L && L.wrapperOf(out)) { const r = L.unwrap(out, {from: fromHost}); if (r.url) out = r.url; }
    if (L && L.scannerOf(out)) return out;
    return root.EGParams ? root.EGParams.clean(out).url : out;
  }
  async function copyText(text) {
    if (!C.offscreen) return {ok: false};
    const has = C.runtime.getContexts ? (await C.runtime.getContexts({contextTypes: ["OFFSCREEN_DOCUMENT"]})).length > 0 : false;
    if (!has) await C.offscreen.createDocument({url: "offscreen.html", reasons: ["CLIPBOARD"], justification: "Copy a cleaned link to the clipboard."});
    try { return await C.runtime.sendMessage({type: "offscreen-copy", text}); } finally { C.offscreen.closeDocument().catch(() => {}); }
  }
  async function copyClean(linkUrl, pageUrl = null) {
    if (typeof linkUrl !== "string" || !/^https?:/i.test(linkUrl)) return {ok: false};
    const text = cleanLink(linkUrl, hosts.hostOfUrl(pageUrl || ""));
    const result = await copyText(text);
    return {ok: Boolean(result && result.ok), text};
  }
  if (C.contextMenus) {
    C.runtime.onInstalled.addListener(() => {
      C.contextMenus.removeAll(() => C.contextMenus.create({id: MENU, title: "Copy clean link", contexts: ["link"]}));
    });
    C.contextMenus.onClicked.addListener((info) => { if (info.menuItemId === MENU) copyClean(info.linkUrl, info.frameUrl || info.pageUrl).catch(() => {}); });
  }

  // ---- reconciled browser policy -----------------------------------------------------------
  // A saved preference is intent. Only read-back from DNR makes it an applied receipt.
  // Dynamic and session updates are individually atomic, not a transaction together.
  // Revoke session permissions first, install denies, then add journaled permissions.
  const CONTROLLER_KEY = "egressGuardController";
  const GRANT_KEY = "egressGuardGrants";
  const RECOVERY_ALARM = "eg-reconcile";
  const ENDPOINT_BASE = 400000;
  const PERSISTENT_ALLOW_BASE = 600000;
  const MAX_GRANTS = 500;
  // Bounded, in-memory navigation prewarming, never a persistent visit history.
  // The registered dynamic policy/receipt can retain a site until reconciliation;
  // these transient contexts themselves are never restored after worker restart.
  const MAX_PREWARM_CONTEXTS = 128, PREWARM_MS = 60000;
  const EMBED_MS = 60 * 60000;
  const EPOCH = `${C.runtime.getManifest ? C.runtime.getManifest().version : "0.8"}:${LISTS.build || "source"}:${hosts.psl.sha256}`;
  let loaded = false, restoredSessions = false;
  let endedWhileAsleep = [];
  let grants = [], journal = null, savedReceipt = null, applied = null;
  let endpointIds = {};
  let lastWall = Date.now();
  const knownTabs = new Map();
  const prewarmContexts = new Map(); // source tab id -> {site, expiresAt}
  const policy = {state: "pending", desiredRevision: null, savedRevision: null, appliedRevision: null,
    error: null, grantsPending: false, expirySemantics: "scheduled", warnings: [], topPartyCoverage: "unknown"};
  let hardening = {schema: 1, revision: 0, enabled: false};
  let hardeningLoaded = false, hardeningSaved = false, hardeningError = "";
  let syncing = Promise.resolve();
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const canonical = (v) => JSON.stringify(v, function (key, value) {
    if (value && typeof value === "object" && !Array.isArray(value)) return Object.fromEntries(Object.keys(value).sort().map((k) => [k, value[k]]));
    return value;
  });
  const sameRules = (a, b) => canonical([...a].sort((x, y) => x.id - y.id)) === canonical([...b].sort((x, y) => x.id - y.id));
  async function digest(value) {
    const bytes = Uint8Array.from(unescape(encodeURIComponent(canonical(value))), (c) => c.charCodeAt(0));
    return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 24);
  }
  const noteError = (error) => { policy.state = "degraded"; policy.error = String(error && error.message || error); };
  function forgetDynamicReceipt() {
    applied = null;
    policy.dynamicRevision = null; policy.appliedRevision = null;
    policy.topPartyCoverage = "unknown";
  }
  function serial(fn) {
    const run = syncing.catch(() => {}).then(fn);
    syncing = run;
    return run;
  }

  async function loadHardening() {
    if (hardeningLoaded || !hardeningApi) return;
    try {
      const raw = (await C.storage.local.get(hardeningApi.KEY))[hardeningApi.KEY];
      if (raw !== undefined) { hardening = hardeningApi.validateState(raw); hardeningSaved = true; }
      hardeningLoaded = true; hardeningError = "";
    } catch (error) {
      hardeningError = String(error && error.message || error).slice(0, 300);
      // Do not silently remove a previously installed restriction when its saved
      // intent cannot be read. The normal policy failure path keeps last rules.
      throw error;
    }
  }

  async function hardeningStatus() {
    if (!hardeningApi) return {error: "Client Hints control is unavailable in this build."};
    await loadHardening().catch(() => {});
    let observed = null, readError = "";
    try { observed = (await C.declarativeNetRequest.getDynamicRules()).filter(rule => hardeningApi.ownsRuleId(rule.id)); }
    catch (error) { readError = String(error && error.message || error).slice(0, 300); }
    const enabledRules = hardeningApi.compile({enabled: true, priority: dnr.PRIORITY.clientHints});
    const wanted = hardening.enabled ? enabledRules : [];
    const rulesConfirmed = Boolean(!hardeningError && observed && sameRules(observed, wanted));
    const installed = observed === null ? null : sameRules(observed, enabledRules);
    const state = hardeningError || readError ? "degraded" : hardening.enabled
      ? (installed ? "installed" : "pending") : observed.length ? "release-pending" : "inactive";
    return {schema: 1, control: "high-entropy-client-hints", ...hardeningApi.CAPABILITIES,
      saved: hardeningSaved, enabled: hardening.enabled, revision: hardening.revision,
      appliedRevision: rulesConfirmed ? hardening.revision : null, state, rulesConfirmed, installed,
      expectedRuleCount: wanted.length, observedRuleCount: observed === null ? null : observed.length,
      verifiedRuleCount: observed === null ? null : enabledRules.filter(rule => observed.some(actual => canonical(actual) === canonical(rule))).length,
      ruleIds: enabledRules.map(rule => rule.id), requestHeaders: [...hardeningApi.REQUEST_HEADERS],
      error: hardeningError || readError || (!rulesConfirmed ? policy.error || "The requested Client Hints rules have not been confirmed." : ""),
      policyState: policy.state, policyError: policy.error || ""};
  }

  async function setHardeningNow(enabled) {
    if (!hardeningApi) return {error: "Client Hints control is unavailable in this build."};
    hardeningApi.validateEnabled(enabled);
    await loadHardening().catch(() => {}); // an explicit choice can replace corrupt saved intent
    const replacement = {schema: 1, revision: Number.isSafeInteger(hardening.revision + 1) ? hardening.revision + 1 : 1, enabled};
    await C.storage.local.set({[hardeningApi.KEY]: replacement});
    hardening = replacement; hardeningSaved = hardeningLoaded = true; hardeningError = "";
    // This runs ONLY inside the shared DNR queue. No second owner races the main
    // reconciler; a saved checkbox cannot claim a successful rule installation.
    await apply().catch(() => {});
    return hardeningStatus();
  }

  async function retryHardeningNow() {
    await loadHardening().catch(() => {});
    if (hardeningSaved && !hardeningError) await apply().catch(() => {});
    return hardeningStatus();
  }

  const safelyScopedSite = (site) => hosts.siteOf(site) === site && hosts.canScopeSite(site);
  // Wildcard registry bases are conservatively excluded with their descendants:
  // DNR topDomains cannot express "all child tenants except the base hostname".
  const preparedHostScope = (site, host) => Boolean(site && safelyScopedSite(site) && hosts.inSiteScope(host, site) &&
    !hosts.scopeExclusions(site).some((boundary) => hosts.withinScope(host, boundary)));
  function preparationFor(site, topHost = site) {
    const revision = applied && applied.revision || null;
    const canPrepare = preparedHostScope(site, topHost);
    const base = {site, revision, canPrepare};
    if (!topHost) return {...base, state: "not-applicable"};
    if (!applied) return {...base, state: "unknown"};
    const mode = ((site && applied.effectiveModes.sites[site]) || applied.effectiveModes.defaultMode);
    if (mode !== "strict") return {...base, state: "not-applicable"};
    if (applied.preparationSchema !== 1 || !Array.isArray(applied.preparedSites)) return {...base, state: "unknown"};
    return {...base, state: canPrepare && applied.preparedSites.includes(site) ? "prepared" : applied.preparationHold ? "held" : "unknown",
      ...(!canPrepare ? {reason: hosts.normalizeHost(topHost)
        ? "This public-suffix or wildcard-registry address cannot be prepared safely with Chrome's domain conditions."
        : "IP addresses and single-label hosts cannot be prepared safely with Chrome's domain conditions. Default Strict still holds their active resources."} : {})};
  }
  function preparationForUrl(url) {
    let parsed;
    try { parsed = new URL(url); } catch { return preparationFor(null); }
    if (!["http:", "https:"].includes(parsed.protocol)) return preparationFor(null);
    const host = hosts.hostOfUrl(url);
    // Raw HTTP(S) hostnames are used only for an honest unsupported-address
    // receipt. They never become a DNR exclusion, permission or prepared scope.
    return preparationFor(host && hosts.siteOf(host), host || parsed.hostname);
  }

  function isolationFor(site, topHost = site) {
    const requested = site && modes.sites[site] === "isolated";
    const recorded = Boolean(site && applied && applied.effectiveModes.sites[site] === "isolated");
    if (!requested && !recorded) return null;
    const supported = preparedHostScope(site, topHost);
    const active = supported && recorded;
    return {state: !supported ? "unsupported" : policy.state === "degraded" ? "degraded" : requested && active && policy.state === "applied" ? "applied" : "pending",
      active, requested: Boolean(requested), revision: active ? applied.revision : null,
      resourceScope: "cross-top-site-subresources", httpHeaders: [...dnr.ISOLATION_REQUEST_HEADERS, "set-cookie"],
      navigationScope: "destination-site-headers", existingConnections: "not-revoked", reloadNeeded: true,
      ...(!supported ? {reason: "This public-suffix or wildcard-registry address cannot be isolated safely with Chrome's domain conditions."} : {})};
  }

  function preparationCandidates(activeSites, requestedModes, now) {
    for (const [tabId, entry] of prewarmContexts) if (entry.expiresAt <= now || entry.expiresAt > now + PREWARM_MS) prewarmContexts.delete(tabId);
    if (requestedModes.defaultMode !== "strict") prewarmContexts.clear();
    return [...new Set([...activeSites, ...[...prewarmContexts.values()].map((entry) => entry.site)])].sort();
  }

  function prewarm(url, tabId) {
    const host = hosts.hostOfUrl(url || ""), site = hosts.siteOf(host);
    if (!preparedHostScope(site, host)) return Promise.resolve();
    return serial(async () => {
      if (!loaded) await loadState();
      if (modes.defaultMode !== "strict") return;
      prewarmContexts.delete(tabId); prewarmContexts.set(tabId, {site, expiresAt: Date.now() + PREWARM_MS});
      while (prewarmContexts.size > MAX_PREWARM_CONTEXTS) prewarmContexts.delete(prewarmContexts.keys().next().value);
      await apply();
    });
  }

  async function loadState() {
    await Promise.all([store.load(), loadGenericOff(), loadModes(), loadHardening(), loadPauses().then((ended) => { endedWhileAsleep = ended; }), retireNoise().catch(() => {})]);
    const [session, local] = await Promise.all([C.storage.session.get(GRANT_KEY), C.storage.local.get(CONTROLLER_KEY)]);
    journal = session[GRANT_KEY]; savedReceipt = local[CONTROLLER_KEY];
    if (savedReceipt && savedReceipt.schema === 2 && Number.isFinite(savedReceipt.observedAt)) lastWall = Math.max(savedReceipt.observedAt, Number(savedReceipt.clockHighWater) || 0);
    for (const msg of store.rejected) if (!policy.warnings.includes(msg)) policy.warnings.push(msg);
    if (savedReceipt && savedReceipt.epoch !== EPOCH) {
      store.exceptions = []; pauses = {};
      policy.warnings.push("Temporary permissions were revoked after an extension or policy-bundle update.");
    }
    for (const site of Object.keys(pauses)) if (modes.sites[site] === "isolated") delete pauses[site];
    // Complete the conservative migration before any newly compiled permissions.
    await Promise.all([store.save(), saveModes(), savePauses()]);
    loaded = true;
  }

  function rulesForGrant(entry) {
    if (entry.kind === "continue") return dnr.continueRules(entry.id, entry.host, entry.tabId);
    if (entry.kind === "pass") {
      if (entry.unmatched !== true) return [dnr.scannerPassRule(entry.id, entry.host, entry.tabId, entry.url || null)];
      // Respect an explicit cleaning-off choice, including a running pause.
      // The sanitation tier also stays below Relaxed's existing allow tier.
      const cleanOff = effectiveModes().cleanOff.includes(hosts.siteOf(entry.host));
      return dnr.emailCandidatePassRules(entry.id, entry.host, entry.tabId, entry.url,
        cleanOff ? {bounce: false, referrer: false} : entry.sanitation);
    }
    if (entry.kind === "embed") return [dnr.embedRule(entry.id, entry.embed, entry.tabId, {withCookies: entry.withCookies, topSite: entry.site})];
    throw new Error("Unknown permission kind.");
  }
  const grantWidth = entry => entry.kind === "continue" ? 2 : entry.kind === "pass" && entry.unmatched === true ? 3 : 1;
  const reservedGrantIds = entry => Array.from({length: grantWidth(entry)}, (_, offset) => entry.id + offset);

  function validGrant(entry, now) {
    if (!entry || typeof entry !== "object" || !Number.isInteger(entry.id) || !Number.isInteger(entry.tabId) || entry.tabId < 0 ||
        !Number.isFinite(entry.createdAt) || !Number.isFinite(entry.expiresAt) || entry.createdAt > now || entry.expiresAt <= now) return false;
    const limits = {continue: CONTINUE_MINUTES * 60000, pass: PASS_MS, embed: EMBED_MS};
    if (!limits[entry.kind] || entry.expiresAt - entry.createdAt > limits[entry.kind] || entry.expiresAt <= entry.createdAt) return false;
    if (entry.unmatched === true && (entry.kind !== "pass" || entry.expiresAt - entry.createdAt > 15000)) return false;
    const ranges = {continue: [CONTINUE_BASE, PASS_BASE], pass: [PASS_BASE, EMBED_BASE], embed: [EMBED_BASE, ENDPOINT_BASE]};
    if (entry.id < ranges[entry.kind][0] || entry.id + grantWidth(entry) - 1 >= ranges[entry.kind][1]) return false;
    if (entry.kind === "embed" && (hosts.siteOf(entry.site) !== entry.site || typeof entry.withCookies !== "boolean")) return false;
    if (entry.kind !== "embed" && hosts.normalizeHost(entry.host) !== entry.host) return false;
    try { rulesForGrant(entry); return true; } catch { return false; }
  }

  async function eligibleGrant(entry, tabs, now) {
    if (!validGrant(entry, now)) return false;
    const tab = tabs.find((t) => t.id === entry.tabId);
    if (!tab) return false;
    const host = hosts.hostOfUrl(tab.url || "");
    if (entry.kind === "embed") {
      if (hosts.siteOf(host) !== entry.site) return false;
      if (dnr.EMBEDS.find((e) => e.id === entry.embed).domains.some((name) => crossesIsolation(entry.site, name, false))) return false;
      // Any provider that has become a listed threat loses ordinary load/cookie grants.
      for (const name of dnr.EMBEDS.find((e) => e.id === entry.embed).domains) if (await isThreat(name)) return false;
    } else if (entry.kind === "pass") {
      if (await isThreat(entry.host)) return false;
      // A pass is consumed at the first committed web navigation. Only the interstitial may keep it.
      if (!String(tab.url || "").startsWith(OWN + "unwrap.html")) return false;
    } else {
      if (host !== entry.host) {
        const target = String(tab.url || "").startsWith(OWN + "warning.html") && dnr.parseWarning(tab.url);
        if (!target || target.host !== entry.host) return false;
      }
      if (!(await isThreat(entry.host))) return false;
    }
    return true;
  }

  async function readTabs() {
    const tabs = await C.tabs.query({});
    // A trusted sender can be more recent than tabs.query during navigation. It is
    // never restored across worker lifetimes; removal/navigation events clear it.
    for (const [id, tab] of knownTabs) if (!tabs.some((t) => t.id === id)) tabs.push(tab);
    return tabs;
  }

  function checkQuota(dynamicRules, sessionRules) {
    const D = C.declarativeNetRequest;
    const unsafe = dynamicRules.filter((r) => !["block", "allow", "allowAllRequests", "upgradeScheme"].includes(r.action.type)).length;
    if (dynamicRules.length > (D.MAX_NUMBER_OF_DYNAMIC_RULES || 30000) || unsafe > (D.MAX_NUMBER_OF_UNSAFE_DYNAMIC_RULES || 5000)) throw new Error("Policy exceeds Chrome's dynamic-rule capacity. Reduce site overrides; the previous applied rules remain active.");
    if (sessionRules.length > (D.MAX_NUMBER_OF_SESSION_RULES || 5000)) throw new Error("Policy exceeds Chrome's session-rule capacity. Revoke an unused permission first.");
    for (const list of [dynamicRules, sessionRules]) if (list.filter((r) => r.condition.regexFilter).length > (D.MAX_NUMBER_OF_REGEX_RULES || 1000)) throw new Error("Policy exceeds Chrome's regular-expression rule capacity.");
  }

  async function revokeSessionOnFailure() {
    // A rejected metadata write must never leave a successful, untracked allow.
    grants = []; endpointIds = {};
    const hadEndpoints = store.exceptions.length > 0;
    store.exceptions = [];
    policy.sessionRevision = null; policy.appliedRevision = null;
    if (applied) delete applied.sessionDigest;
    try {
      const current = await C.declarativeNetRequest.getSessionRules();
      if (current.length) await C.declarativeNetRequest.updateSessionRules({removeRuleIds: current.map((r) => r.id)});
      policy.grantsPending = (await C.declarativeNetRequest.getSessionRules()).length > 0;
    } catch { policy.grantsPending = true; }
    if (hadEndpoints) await store.save().catch(() => {});
  }

  function eligibleEndpoint(exc, tabs) {
    if (!Number.isInteger(exc.tabId) || exc.tabId < 0) return false;
    const tab = tabs.find((t) => t.id === exc.tabId);
    const top = tab && hosts.hostOfUrl(tab.url || "");
    return Boolean(top && hosts.inSiteScope(top, exc.site));
  }

  async function saveEndpointRevocations(kept) {
    if (kept.length === store.exceptions.length) return;
    store.exceptions = kept;
    await store.save().catch((error) => { policy.warnings.push(`Local endpoint deletion failed: ${String(error.message || error)}. Consult the policy receipt for browser revocation status.`); });
  }

  async function revalidatePermissions(now, rollback, tabs) {
    const keepRules = [], keepExceptions = [];
    for (const rule of store.rules) {
      if (rule.expiresAt !== undefined && rule.expiresAt <= now) continue;
      if (rule.action === "allow" && (rollback || rule.expiresAt !== undefined && crossesIsolation(rule.site, rule.host, false) || await isThreat(rule.host))) continue;
      keepRules.push(rule);
    }
    for (const exc of store.exceptions) {
      if (!eligibleEndpoint(exc, tabs) || crossesIsolation(exc.site, exc.host, false) || rollback || exc.expiresAt <= now || (exc.createdAt !== undefined && exc.createdAt > now) || await isThreat(exc.host)) continue;
      keepExceptions.push(exc);
    }
    if (keepRules.length !== store.rules.length || keepExceptions.length !== store.exceptions.length) {
      // Revocation takes effect even if persistence fails. Startup revalidates again.
      store.rules = keepRules; store.exceptions = keepExceptions;
      await store.save().catch((error) => { policy.warnings.push(`Revocations could not be saved: ${String(error.message || error)}`); });
    }
    const nextModes = clone(modes);
    let changed = false;
    for (const [site, names] of Object.entries(nextModes.allowHosts)) {
      const keep = [];
      for (const name of names) if (!(await isThreat(name))) keep.push(name);
      if (keep.length !== names.length) { changed = true; if (keep.length) nextModes.allowHosts[site] = keep; else delete nextModes.allowHosts[site]; }
    }
    if (changed) {
      modes = nextModes;
      await saveModes().catch((error) => { modes = nextModes; policy.warnings.push(`Threat reclassification could not be saved: ${String(error.message || error)}`); });
    }
    if (rollback) {
      grants = []; pauses = {}; prewarmContexts.clear();
      policy.warnings.push("The system clock moved backwards; temporary permissions were revoked.");
      await savePauses().catch(() => { pauses = {}; });
    }
    let expiredPause = false;
    for (const [site, until] of Object.entries(pauses)) if (until <= now || modes.sites[site] === "isolated") { delete pauses[site]; expiredPause = true; }
    if (expiredPause) {
      const desired = clone(pauses);
      await savePauses().catch((error) => { pauses = desired; policy.warnings.push(`Expired pauses could not be saved: ${String(error.message || error)}`); });
    }
  }

  /** Dynamic rules for learned decisions that act (core/tiers.js): parties, link decorations, lifted classifier addresses. */
  async function compileLearned() {
    const state = (await learnerLoaded) || learnerApi.createState();
    if (!tiersApi || !learning) return learnerApi.compile(state, {firstId: LEARNED_BASE, priority: dnr.PRIORITY.learned});
    const rules = learnerApi.compile(state, {firstId: LEARNED_BASE, priority: dnr.PRIORITY.learned, enforced: tiersApi.enforced(learning.tiers, "party")});
    if (decoApi) rules.push(...decoApi.compile(tiersApi.enforced(learning.tiers, "param"), {firstId: DECORATION_BASE, priority: dnr.PRIORITY.params}));
    // A classifier address lifted on some site cannot keep its static rule (static rules have no per-site exceptions):
    // that rule is switched off and replaced by a dynamic one that skips those sites.
    let id = URL_OVERRIDE_BASE;
    for (const {subject, tier, off} of tiersApi.enforced(learning.tiers, "url")) {
      const entry = urlIndex.get(subject);
      if (!entry || !off.length || id >= URL_OVERRIDE_BASE + 5000) continue;
      const [host, ...rest] = subject.split("/");
      rules.push(dnr.compileLearnedUrl({host, path: rest.length ? `/${rest.join("/")}` : ""}, tier, {id: id++, priority: dnr.PRIORITY.learned, excludedTopDomains: off}));
    }
    return rules;
  }
  /**
   * The classifier's addresses ship as two static rulesets (learned-browser-T1 strips cookies, learned-browser-T2 blocks),
   * off by default. Each entry's rule is switched on only while core/tiers.js has it acting at that tier everywhere;
   * every other rule is switched off before its ruleset is enabled, so nothing in shadow ever acts.
   */
  let learnedSetsApplied = null;    // the last state confirmed in Chrome; Chrome is asked again only when it changes
  async function reconcileLearnedRulesets() {
    const D = C.declarativeNetRequest, sets = LEARNED_URLS.rulesets || {};
    if (!urlIndex.size || !D.updateStaticRules || !D.getDisabledRuleIds || !tiersApi || !learning) return;
    const want = {T1: new Set(), T2: new Set()}, all = {T1: [], T2: []};
    for (const [, entry] of urlIndex) {
      all.T1.push(entry.id);
      if (entry.max === "T2") all.T2.push(entry.id);
      const d = tiersApi.get(learning.tiers, entry.key);
      if (d && !d.undone && !d.demoted && !d.off.length && d.tier !== "T0") want[d.tier].add(entry.id);
    }
    const signature = `${[...want.T1].join(",")}|${[...want.T2].join(",")}`;
    if (signature === learnedSetsApplied) return;
    learnedSetsApplied = null;
    const enabled = new Set(await D.getEnabledRulesets());
    for (const tier of ["T1", "T2"]) {
      const rulesetId = sets[tier];
      if (!rulesetId || !all[tier].length) continue;
      const disabled = new Set(await D.getDisabledRuleIds({rulesetId}));
      const disableRuleIds = all[tier].filter((rid) => !want[tier].has(rid) && !disabled.has(rid));
      const enableRuleIds = all[tier].filter((rid) => want[tier].has(rid) && disabled.has(rid));
      if (disableRuleIds.length || enableRuleIds.length) await D.updateStaticRules({rulesetId, disableRuleIds, enableRuleIds});
      const on = want[tier].size > 0;
      if (on !== enabled.has(rulesetId)) await D.updateEnabledRulesets(on ? {enableRulesetIds: [rulesetId]} : {disableRulesetIds: [rulesetId]});
    }
    learnedSetsApplied = signature;
  }

  async function reconcile() {
    const D = C.declarativeNetRequest;
    const now = Date.now(), rollback = now < lastWall - 1000;
    lastWall = Math.max(lastWall, now);
    policy.state = "pending"; policy.error = null;
    const [tabs, currentDynamic, currentSession] = await Promise.all([readTabs(), D.getDynamicRules(), D.getSessionRules()]);
    const currentDigest = await digest(currentDynamic);
    if (applied && applied.dynamicDigest !== currentDigest) forgetDynamicReceipt();
    if (!applied && savedReceipt && savedReceipt.schema === 2 && savedReceipt.epoch === EPOCH &&
        savedReceipt.dynamicDigest === currentDigest) {
      applied = savedReceipt;
      policy.dynamicRevision = applied.revision;
      policy.topPartyCoverage = applied.preparationSchema === 1 ? (applied.preparationHold ? "closed-until-prepared" : "explicit-top-sites") : "unknown";
    }
    await revalidatePermissions(now, rollback, tabs);
    const validJournal = journal && journal.schema === 2 && journal.epoch === EPOCH && journal.phase === "applied" && !rollback &&
      Number.isFinite(journal.observedAt) && journal.observedAt <= now + 1000;
    if (!restoredSessions) {
      grants = []; endpointIds = {};
      const restored = [], usedEndpointIds = new Set();
      const groups = validJournal && Array.isArray(journal.endpoints) ? journal.endpoints : [];
      for (const exc of store.exceptions) {
        const group = groups.find((g) => g && g.id === exc.id && canonical(g.exception) === canonical(exc));
        if (!group || !Number.isInteger(group.ruleId) || group.ruleId < ENDPOINT_BASE || group.ruleId + 1 >= dnr.MODE_BASE ||
            group.ruleId % 2 !== 0 || usedEndpointIds.has(group.ruleId) || usedEndpointIds.has(group.ruleId + 1)) continue;
        const expected = dnr.compileUserState([], [exc], now, {firstId: group.ruleId}).rules;
        if (expected.length !== 2 || !expected.every((r) => currentSession.some((actual) => canonical(actual) === canonical(r)))) continue;
        restored.push(exc); endpointIds[exc.id] = group.ruleId;
        usedEndpointIds.add(group.ruleId); usedEndpointIds.add(group.ruleId + 1);
      }
      // No journal (fresh browser session), an interrupted intent, a missing rule
      // or a missing sanitation pair all require a fresh explicit repair action.
      await saveEndpointRevocations(restored);
      if (validJournal && Array.isArray(journal.entries)) {
        const ids = new Set();
        for (const entry of journal.entries.slice(0, MAX_GRANTS)) {
          if (!(await eligibleGrant(entry, tabs, now))) continue;
          const wanted = rulesForGrant(entry);
          const reserved = reservedGrantIds(entry);
          if (reserved.some(id => ids.has(id))) continue;
          // Never resurrect a missing/revoked grant from stale metadata. In-flight
          // intents and partially installed groups are discarded on worker restart.
          if (!wanted.every((r) => currentSession.some((actual) => canonical(actual) === canonical(r)))) continue;
          grants.push(entry); reserved.forEach(id => ids.add(id));
        }
      }
      restoredSessions = true;
    } else {
      const keep = [];
      for (const entry of grants) if (await eligibleGrant(entry, tabs, now)) keep.push(entry);
      grants = keep;
    }
    const tabIdsBySite = {};
    for (const tab of tabs) {
      const host = hosts.hostOfUrl(tab.url || "");
      if (host && Number.isInteger(tab.id) && tab.id >= 0) (tabIdsBySite[host] ||= []).push(tab.id);
    }
    const activeSites = [...new Set(Object.keys(tabIdsBySite).map((h) => hosts.siteOf(h)).filter((site) => site && safelyScopedSite(site)))].sort();
    const requestedModes = clone(effectiveModes());
    const topSites = preparationCandidates(activeSites, requestedModes, now);
    const compiled = dnr.compileUserState(store.rules.filter((r) => r.action !== "allow"), [], now);
    const persistent = dnr.compileUserState(store.rules.filter((r) => r.action === "allow"), [], now, {firstId: PERSISTENT_ALLOW_BASE, tabIdsBySite});
    endpointIds = Object.fromEntries(store.exceptions.filter((exc) => Number.isInteger(endpointIds[exc.id])).map((exc) => [exc.id, endpointIds[exc.id]]));
    const usedEndpoints = new Set(Object.values(endpointIds).flatMap((id) => [id, id + 1]));
    const endpointRules = [], endpointGroups = [];
    for (const exc of store.exceptions) {
      if (!endpointIds[exc.id]) {
        let id = ENDPOINT_BASE;
        while (usedEndpoints.has(id) || usedEndpoints.has(id + 1)) id += 2;
        endpointIds[exc.id] = id; usedEndpoints.add(id); usedEndpoints.add(id + 1);
      }
      const ruleId = endpointIds[exc.id];
      const pair = dnr.compileUserState([], [exc], now, {firstId: ruleId, tabIdsBySite}).rules;
      if (pair.length !== 2) throw new Error("The source tab no longer matches the endpoint permission.");
      endpointRules.push(...pair);
      endpointGroups.push({id: exc.id, ruleId, exception: clone(exc)});
    }
    const siteModes = dnr.compileModes(requestedModes, {topSites});
    const hardeningRules = hardeningApi ? hardeningApi.compile({enabled: hardening.enabled, priority: dnr.PRIORITY.clientHints}) : [];
    const learnedRules = learnerApi ? await compileLearned() : [];
    await reconcileLearnedRulesets();
    const wantedDynamic = [...compiled.rules, ...siteModes.rules, ...hardeningRules, ...learnedRules];
    const wantedSession = [...grants.flatMap(rulesForGrant), ...persistent.rules, ...endpointRules];
    const snapshot = {schema: 2, epoch: EPOCH, modes: clone(modes), effectiveModes: requestedModes, pauses: clone(pauses), rules: store.snapshot(), topSites,
      preparationSchema: 1, preparationHold: siteModes.preparationHold, preparedSites: siteModes.preparedSites, privacyHardening: clone(hardening)};
    const revision = await digest({...snapshot, grants, dynamic: wantedDynamic, session: wantedSession});
    policy.desiredRevision = revision;
    checkQuota(wantedDynamic, wantedSession);

    // Revocations precede permission additions and dynamic changes. Unknown rules,
    // including rules from older extension versions, are removed unconditionally.
    const remove = currentSession.filter((old) => !wantedSession.some((r) => canonical(r) === canonical(old))).map((r) => r.id);
    if (remove.length) await D.updateSessionRules({removeRuleIds: remove});
    if (!sameRules(currentDynamic, wantedDynamic)) {
      await D.updateDynamicRules({removeRuleIds: currentDynamic.map((r) => r.id), addRules: wantedDynamic});
      // A successful mutation invalidates the old receipt immediately. If the
      // readback fails, neither old nor requested policy is attested as current.
      forgetDynamicReceipt();
    }
    const checkedDynamic = await D.getDynamicRules();
    if (!sameRules(checkedDynamic, wantedDynamic)) throw new Error("Chrome did not confirm the requested dynamic policy.");
    // Dynamic modes are independently confirmed even if a later session/storage step fails.
    applied = {...snapshot, revision, dynamicDigest: await digest(checkedDynamic), observedAt: now, clockHighWater: lastWall};
    policy.dynamicRevision = revision; policy.appliedRevision = null;
    policy.topPartyCoverage = siteModes.preparationHold ? "closed-until-prepared" : "explicit-top-sites";
    sources = compiled.sources; modeKinds = {...siteModes.kinds, ...Object.fromEntries(hardeningRules.map(rule => [rule.id, "client-hints"])),
      ...Object.fromEntries(learnedRules.map((rule) => [rule.id, rule.action.type !== "block" ? null : rule.id >= URL_OVERRIDE_BASE ? "learned-browser-T2" : "learned"]))};
    decorationIds = new Set(learnedRules.filter((rule) => rule.id >= DECORATION_BASE && rule.id < URL_OVERRIDE_BASE).map((rule) => rule.id));
    allowIds = new Set(compiled.rules.filter((r) => r.action.type !== "block").map((r) => r.id));

    const intent = {schema: 2, epoch: EPOCH, phase: "intent", revision, observedAt: now, entries: clone(grants), endpoints: endpointGroups};
    await C.storage.session.set({[GRANT_KEY]: intent});
    policy.savedRevision = revision;
    const beforeAdd = await D.getSessionRules();
    if (!sameRules(beforeAdd, wantedSession)) await D.updateSessionRules({removeRuleIds: beforeAdd.map((r) => r.id), addRules: wantedSession});
    const checkedSession = await D.getSessionRules();
    if (!sameRules(checkedSession, wantedSession)) throw new Error("Chrome did not confirm the requested session permissions.");
    journal = {...intent, phase: "applied"};
    await C.storage.session.set({[GRANT_KEY]: journal});
    await C.storage.session.remove(["continues", "passes", "embeds"]); // superseded, never trusted for restoration
    applied = {...applied, sessionDigest: await digest(checkedSession)};
    await C.storage.local.set({[CONTROLLER_KEY]: applied});
    policy.appliedRevision = revision; policy.sessionRevision = revision; policy.state = "applied"; policy.error = null; policy.grantsPending = false;
    policy.warnings = [...new Set(policy.warnings)].slice(-20);
    await schedule();
  }

  async function apply() {
    try {
      if (!loaded) await loadState();
      await reconcile();
      for (const site of endedWhileAsleep.splice(0)) await broadcastSite(site);
    } catch (error) {
      noteError(error);
      await revokeSessionOnFailure();
      // If even loading preferences failed, strip legacy permissive dynamic rules;
      // retain blocks/headers. No unknown stored permission is trusted by default.
      if (!loaded) {
        try {
          const current = await C.declarativeNetRequest.getDynamicRules();
          const permissive = current.filter((r) => ["allow", "allowAllRequests"].includes(r.action.type));
          if (permissive.length) await C.declarativeNetRequest.updateDynamicRules({removeRuleIds: permissive.map((r) => r.id)});
        } catch { policy.grantsPending = true; }
      }
      await C.alarms.create(RECOVERY_ALARM, {delayInMinutes: 1, periodInMinutes: 1});
      throw error;
    }
  }
  function sync() { return serial(apply); }
  // Initialization never permanently poisons the message handlers. A recovery
  // alarm and the popup's Retry run the same idempotent reconciliation again.
  const ready = sync().catch(() => undefined);

  async function schedule() {
    await C.alarms.clear(ALARM);
    const now = Date.now();
    const times = [...store.rules, ...store.exceptions, ...grants].map((x) => x.expiresAt)
      .concat(Object.values(pauses), [...prewarmContexts.values()].map((entry) => entry.expiresAt)).filter((t) => Number.isFinite(t) && t > now);
    if (times.length) await C.alarms.create(ALARM, {when: Math.max(Math.min(...times), now + 1000)});
    await C.alarms.create(RECOVERY_ALARM, {delayInMinutes: 1, periodInMinutes: 1});
  }

  async function continues() { return grants.filter((entry) => entry.kind === "continue").map(clone); }
  const ruleIds = (entry) => rulesForGrant(entry).map((r) => r.id);
  async function changeGrantsNow(change) {
      if (!loaded) await loadState();
      const before = grants.map(clone);
      const next = change(before);
      const requested = next.filter((entry) => !before.some((old) => canonical(old) === canonical(entry)));
      if (next.length > MAX_GRANTS) throw new Error("Too many active temporary permissions.");
      grants = next;
      await apply();
      if (requested.some((entry) => !grants.some((actual) => canonical(actual) === canonical(entry)))) {
        throw new Error("The permission was refused: its tab or site mode changed, its deadline passed, or the provider is now a threat. Reload the page and review the request.");
      }
  }
  function changeGrants(change) { return serial(() => changeGrantsNow(change)); }
  async function dropEndpointsNow(test) {
    const kept = store.exceptions.filter((exc) => !test(exc));
    const changed = kept.length !== store.exceptions.length;
    if (!changed) return false;
    await saveEndpointRevocations(kept);
    await apply();
    return true;
  }
  function dropEndpoints(test) { return serial(() => dropEndpointsNow(test)); }

  const nextGrantId = (list, base, width = 1) => {
    const used = new Set(list.flatMap(reservedGrantIds));
    let id = base;
    while (Array.from({length: width}, (_, i) => id + i).some((n) => used.has(n))) id += width;
    return id;
  };
  function addContinue(host, tabId) {
    return changeGrantsNow((list) => {
      const kept = list.filter((e) => !(e.kind === "continue" && e.tabId === tabId));
      return [...kept, {kind: "continue", id: nextGrantId(kept, CONTINUE_BASE, 2), host, tabId,
        createdAt: Date.now(), expiresAt: Date.now() + CONTINUE_MINUTES * 60000}];
    });
  }
  function dropContinues(test) { return changeGrants((list) => list.filter((e) => e.kind !== "continue" || !test(e))); }

  // ---- is a host on the bundled malware and phishing list? ---------------------------------
  // Unpacked builds ask Chrome itself (testMatchOutcome). Packed builds lack that API, so the worker reads its own
  // packaged threat ruleset once (the CSP allows connect-src 'self' and nothing else).
  let threatNames = null;
  async function isThreat(host) {
    const D = C.declarativeNetRequest;
    if (D.testMatchOutcome) {
      try {
        const outcome = await D.testMatchOutcome({url: `https://${host}/`, type: "main_frame"});
        return outcome.matchedRules.some((m) => listKind(m.rulesetId) === "threats");
      } catch { /* fall through to the packaged list */ }
    }
    if (!threatNames) {
      const files = ((LISTS.lists || {}).threats || {}).files || ["rules/threats.json"];
      threatNames = Promise.all(files.filter((f) => /^rules\/threats(-[0-9]+)?\.json$/.test(f)).map((file) => fetch(OWN + file).then((r) => r.json())))
        .then((sets) => new Set(sets.flat().filter((r) => r.action.type === "block").flatMap((r) => r.condition.requestDomains || [])));
      threatNames.catch(() => { threatNames = null; });
    }
    const names = await threatNames;
    for (let name = host; name.includes("."); name = name.slice(name.indexOf(".") + 1)) if (names.has(name)) return true;
    return false;
  }

  // ---- per-tab blocked log (unpacked builds report matches through onRuleMatchedDebug) ----
  const logs = new Map();           // tabId -> Promise<{items: [...]}>, mirrored to storage.session
  let flushTimer = null;
  function tabLog(tabId) {
    // Cache the promise, not the value, so concurrent matches for one tab share a single log.
    if (!logs.has(tabId)) logs.set(tabId, C.storage.session.get(`log:${tabId}`).then((r) => r[`log:${tabId}`] || {items: []}, () => ({items: []})));
    return logs.get(tabId);
  }
  function flushSoon() {
    if (flushTimer) return;
    flushTimer = setTimeout(async () => {
      flushTimer = null;
      const data = {};
      for (const [tabId, log] of logs) data[`log:${tabId}`] = await log;
      C.storage.session.set(data).catch(() => {});
    }, 200);
  }

  // A large list is split across rulesets "threats", "threats-2", …; they are one list to the user.
  function listKind(rulesetId) { return typeof rulesetId === "string" ? rulesetId.replace(/-[0-9]+$/, "") : rulesetId; }

  function listOf(rule) {
    // Allow rules (your allow rules, timed exceptions, the lists' own exceptions, Relaxed sites) and header changes
    // also report matches; they blocked nothing.
    if (rule.rulesetId === "_dynamic") {
      if (Object.prototype.hasOwnProperty.call(modeKinds, rule.ruleId)) return modeKinds[rule.ruleId] ? {list: modeKinds[rule.ruleId]} : null;
      return allowIds.has(rule.ruleId) ? null : {list: "user", ruleId: sources[rule.ruleId] || null};
    }
    if (rule.rulesetId === "_session") return null;
    const list = dnr.categoryOf(rule.rulesetId);
    return list ? {list} : null;
  }

  async function onMatched(info) {
    const {request, rule} = info;
    if (!request || request.tabId === undefined || request.tabId < 0) return;
    // A cleaned navigation (parameters removed or a redirector unwrapped) counts as a cleaned link.
    if (rule.rulesetId === "params" || rule.rulesetId === "links" || (rule.rulesetId === "_dynamic" && decorationIds.has(rule.ruleId))) bump("links", request.tabId);
    const source = listOf(rule);
    // Email click trackers (core/links.js): a tracker carrying its destination opens it directly; an opaque one stops on
    // the page that names the service.
    if (rule.rulesetId === "links" && request.type === "main_frame") {
      const L = root.EGLinks, scanner = L.scannerOf(request.url), wrapper = scanner ? null : L.wrapperOf(request.url);
      const outcome = scanner && L.EMAIL_TRACKERS.includes(scanner) ? "stopped" : wrapper && EMAIL_DIRECT.has(wrapper.id) ? "direct" : null;
      if (outcome) countWeek(`email_${outcome}`);
      const party = outcome && agg && learningOn() && siteOfUrl(request.url);
      if (party) { telemetryApi.email(agg, {party, outcome}); saveAggSoon(); }
    }
    // The learning layer's block count names the list (onErrorOccurred does not say which rule blocked a request).
    if (source && request.requestId) {
      if (matchedCategory.size >= 1000) matchedCategory.clear();
      matchedCategory.set(request.requestId, source.list);
    }
    if (!source) return;
    let parsed;
    try { parsed = new URL(request.url); } catch { return; }
    const host = hosts.normalizeHost(parsed.hostname);
    if (!host) return;
    const type = request.type === "main_frame" ? "main_frame" : (dnr.CHROME_TO_CORE[request.type] || "other");
    const log = await tabLog(request.tabId);
    const path = (parsed.pathname || "/").slice(0, MAX_PATH);
    const prior = log.items.find((x) => x.host === host && x.path === path && x.type === type && x.list === source.list);
    if (prior) prior.count++;
    else if (log.items.length < MAX_LOG) log.items.push({host, path, type, list: source.list, ruleId: source.ruleId || null, count: 1});
    // An unwrapped link is matched on the navigation that the page load then resets; carry it into the new log.
    if (type === "main_frame") carried.set(request.tabId, {at: Date.now(), item: {host, path, type, list: source.list, ruleId: null, count: 1}});
    flushSoon();
  }

  const carried = new Map();        // tabId -> the navigation-level match that led to this page load
  async function resetTab(tabId, url) {
    const carry = carried.get(tabId);
    // The unwrap page itself is a stop on the way: the match is carried on to the page it opens.
    if (!(typeof url === "string" && url.startsWith(OWN))) carried.delete(tabId);
    const keep = carry && Date.now() - carry.at < 15000 ? [carry.item] : [];
    logs.set(tabId, Promise.resolve({items: keep}));
    await C.storage.session.remove(`log:${tabId}`);
    await C.storage.session.set({[`nav:${tabId}`]: Date.now()});
  }

  /**
   * What the popup can honestly show about blocked requests on a tab:
   *   "debug"  (unpacked builds) every blocked endpoint, from onRuleMatchedDebug;
   *   "counts" (packed builds) per-list counts from getMatchedRules, which reports rules, never addresses;
   *   "badge"  when neither is available (or Chrome's getMatchedRules quota is spent): the toolbar badge only.
   */
  async function blockedReport(tabId) {
    const D = C.declarativeNetRequest;
    if (!Number.isInteger(tabId)) return {feedback: D.onRuleMatchedDebug ? "debug" : "badge", blocked: []};
    if (D.onRuleMatchedDebug) return {feedback: "debug", blocked: (await tabLog(tabId)).items.map((x) => ({...x}))};
    if (!D.getMatchedRules) return {feedback: "badge", blocked: []};
    try {
      const since = (await C.storage.session.get(`nav:${tabId}`))[`nav:${tabId}`];
      const {rulesMatchedInfo = []} = await D.getMatchedRules({tabId, ...(Number.isFinite(since) ? {minTimeStamp: since} : {})});
      const counts = {};
      for (const info of rulesMatchedInfo) {
        const source = listOf(info.rule);
        if (!source) continue;
        counts[source.list] = (counts[source.list] || 0) + 1;
      }
      return {feedback: "counts", blocked: [], counts};
    } catch {
      return {feedback: "badge", blocked: []};
    }
  }

  function retireTab(tabId) {
    if (!Number.isInteger(tabId) || tabId < 0) return Promise.resolve();
    // A page message or prewarm may already be waiting behind a slow rule API.
    // Final deletion must run after those earlier writers, in their same queue;
    // deleting synchronously in onRemoved lets them resurrect a retired context.
    return serial(async () => {
      knownTabs.delete(tabId);
      prewarmContexts.delete(tabId);
      logs.delete(tabId); carried.delete(tabId); counts.links.delete(tabId);
      await C.storage.session.remove([`log:${tabId}`, `nav:${tabId}`]).catch(() => {});
      await saveEndpointRevocations(store.exceptions.filter((entry) => entry.tabId !== tabId));
      grants = grants.filter((entry) => entry.tabId !== tabId);
      await apply();
    });
  }

  // ---- events (registered synchronously so they wake the worker) ----------------
  // A first install opens the welcome page; an update or a Chrome restart does not.
  if (C.runtime.onInstalled) C.runtime.onInstalled.addListener((details) => {
    if (details && details.reason === "install" && C.tabs && C.tabs.create) C.tabs.create({url: `${OWN}welcome.html`}).catch(() => {});
  });
  if (C.declarativeNetRequest.onRuleMatchedDebug) C.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => { onMatched(info).catch(() => {}); });
  if (C.declarativeNetRequest.setExtensionActionOptions) C.declarativeNetRequest.setExtensionActionOptions({displayActionCountAsBadgeText: true}).catch(() => {});
  if (C.action && C.action.setBadgeBackgroundColor) C.action.setBadgeBackgroundColor({color: "#19382e"}).catch(() => {});

  // Navigation events only prewarm named policy; they are not a network barrier.
  // The already-installed preparation hold handles requests that arrive first.
  // Prerender targets need not be visible to tabs.query for safe site preparation.
  if (C.webNavigation) {
    const prepareNavigation = (details) => {
      if (details && details.frameId === 0 && Number.isInteger(details.tabId) && details.tabId >= 0) return prewarm(details.url, details.tabId).catch(() => {});
    };
    for (const event of [C.webNavigation.onBeforeNavigate, C.webNavigation.onCommitted]) if (event) event.addListener(prepareNavigation, {url: [{schemes: ["http", "https"]}]});
    if (C.webNavigation.onTabReplaced) C.webNavigation.onTabReplaced.addListener((details) => {
      // The retired id is explicit; do not depend on a separate onRemoved event.
      if (details && Number.isInteger(details.replacedTabId) && details.replacedTabId >= 0) return retireTab(details.replacedTabId).catch(() => {});
      return sync().catch(() => {});
    });
    // The system proxy refuses a blocked site with a 403 to its CONNECT, which Chrome shows only as "tunnel
    // connection failed". Ask the proxy which layer refused it and show a page that says so.
    if (C.webNavigation.onErrorOccurred) C.webNavigation.onErrorOccurred.addListener((details) => { explainRefusal(details).catch(() => {}); });
  }

  C.tabs.onUpdated.addListener((tabId, info, tab) => {
    if (typeof info.url === "string") {
      knownTabs.set(tabId, {id: tabId, url: info.url});
      const top = hosts.hostOfUrl(info.url);
      dropEndpoints((exc) => exc.tabId === tabId && !(top && hosts.inSiteScope(top, exc.site))).catch(() => {});
      // Same-document navigation need not change the DOM. The content script
      // re-reads its own location; no page-controlled URL is sent as authority.
      C.tabs.sendMessage(tabId, {type: "page-location"}).catch(() => {});
    }
    else if (tab && typeof tab.url === "string") knownTabs.set(tabId, {id: tabId, url: tab.url});
    if (info.status === "loading") resetTab(tabId, (tab && tab.url) || info.url).catch(() => {});
    // A loaded embed is for that page only.
    if (info.status === "loading") dropEmbeds(tabId).catch(() => {});
    if (typeof info.url === "string" && !info.url.startsWith(OWN)) {
      // A "continue once" exception ends when the tab leaves the host it was granted for.
      const host = hosts.hostOfUrl(info.url);
      dropContinues((c) => c.tabId === tabId && host !== c.host).catch(() => {});
      // A scanner pass is for one navigation: once the tab commits any web address (the scanner itself, normally), it is used.
      dropPasses((x) => x.tabId === tabId).catch(() => {});
    }
    if (typeof info.url === "string" || info.status === "loading") sync().catch(() => {});
  });
  C.tabs.onRemoved.addListener((tabId) => retireTab(tabId).catch(() => {}));
  // ---- noticing a rebuilt extension folder ---------------------------------------------------
  // An unpacked extension's files are read from its folder live. When `node scripts/build-browser.mjs` rewrites that
  // folder, rules/build.json changes; the worker notices on its hourly check and the popup asks the user to press
  // the reload arrow. It does NOT call runtime.reload(): in headless Chrome 157 an unpacked extension that reloaded
  // itself came back disabled (developer mode on or off), which would silently switch all protection off.
  // No network: the only read is the extension's own file (connect-src 'self'). Packed builds skip this.
  const REFRESH_ALARM = "eg-rebuilt";
  const REFRESH_MINUTES = 60;
  async function reloadIfRebuilt() {
    if (!LISTS.build || (C.runtime.getManifest && C.runtime.getManifest().update_url)) return "packed";
    let onDisk;
    try { onDisk = await fetch(OWN + "rules/build.json", {cache: "no-store"}).then((r) => r.json()); } catch { return "unreadable"; }
    if (!onDisk || typeof onDisk.build !== "string" || !/^[0-9a-f]{32}$/.test(onDisk.build)) return "unreadable";
    const stale = onDisk.build !== LISTS.build;
    await C.storage.session.set({rebuilt: stale ? {at: Number(onDisk.built_at) || null} : null});
    return stale ? "rebuilt" : "current";
  }
  C.alarms.get(REFRESH_ALARM).then((existing) => {
    if (!existing) C.alarms.create(REFRESH_ALARM, {delayInMinutes: 1, periodInMinutes: REFRESH_MINUTES});
  }).catch(() => {});

  C.alarms.onAlarm.addListener(async (alarm) => {
    if (alarm.name === REFRESH_ALARM) { await reloadIfRebuilt(); return; }
    if (alarm.name === LEARN_ALARM) { await ready; await learningTick().catch(() => {}); return; }
    if (alarm.name !== ALARM && alarm.name !== RECOVERY_ALARM) return;
    await ready;
    const before = applied ? Object.keys(applied.pauses) : [];
    await sync().catch(() => {});
    if (policy.state === "applied") {
      for (const site of before) if (!pausedUntil(site)) await broadcastSite(site);
      await broadcast();
    }
  });

  // ---- refused by the proxy ------------------------------------------------------
  // A local answer from the guard on its reserved name: the blocked site itself is never contacted, and only the
  // system proxy answers it (without it the name does not resolve and nothing happens).
  const WHY = "http://egress-guard.invalid/why?host=";
  /** A top-level load the proxy refused: replace Chrome's bare error with refused.html, naming the layer and list. */
  async function explainRefusal(details) {
    if (details.frameId !== 0 || details.error !== "net::ERR_TUNNEL_CONNECTION_FAILED") return;
    if (!/^https?:/.test(details.url || "")) return;
    const host = hosts.hostOfUrl(details.url);
    if (!host) return;
    const reply = await fetch(WHY + encodeURIComponent(host), {cache: "no-store", credentials: "omit"});
    if (!reply.ok) return;
    const why = await reply.json();
    if (!why || why.blocked !== true || why.host !== host) return;
    // The tab may have moved on while we asked; only replace the failed load itself.
    const tab = await C.tabs.get(details.tabId).catch(() => null);
    if (tab && tab.url && tab.url !== details.url && tab.pendingUrl !== details.url) return;
    const query = new URLSearchParams({layer: why.layer === "dns-filter" ? "dns-filter" : "proxy",
      source: typeof why.source === "string" ? why.source : "", allow: why.can_allow === true ? "1" : "0"});
    // Where this guard keeps permanent allows (it differs between installs); shown as text on the page.
    if (typeof why.allow_file === "string" && why.allow_file.length <= 200) query.set("file", why.allow_file);
    await C.tabs.update(details.tabId, {url: `${OWN}refused.html?${query}#${details.url}`});
  }

  // ---- messaging -------------------------------------------------------------------
  const extensionUrl = (sender, page) => typeof sender.url === "string" && sender.url.startsWith(OWN + page);
  // The popup normally has no tab; opened as popup.html?tab=<id> (development captures) it does.
  const fromPopup = (sender) => extensionUrl(sender, "popup.html");
  const fromWarning = (sender) => sender.tab && Number.isInteger(sender.tab.id) && extensionUrl(sender, "warning.html");
  const fromUnwrap = (sender) => sender.tab && Number.isInteger(sender.tab.id) && sender.frameId === 0 && extensionUrl(sender, "unwrap.html");
  // The first-run page reads the protection check and changes only the three settings it shows.
  const fromWelcome = (sender) => sender.tab && Number.isInteger(sender.tab.id) && sender.frameId === 0 && extensionUrl(sender, "welcome.html");
  const WELCOME_TYPES = new Set(["welcome-state", "set-default-mode", "consent-set", "learner-set"]);
  /** The scanner link the unwrap page in `sender` shows: its own link, or the scanner a link tracker led to. */
  function scannerShownBy(sender) {
    let hash;
    try { hash = new URL(sender.url).hash.slice(1); } catch { return null; }
    const L = root.EGLinks;
    if (L.scannerOf(hash) || L.emailCandidateOf(hash)) return hash;
    const first = L.wrapperOf(hash);
    const r = L.unwrap(hash, {from: first && !first.open ? first.sites[0] : null});
    return r.url && L.scannerOf(r.url) ? r.url : null;
  }
  let candidateBounceRules = null;
  async function candidateSanitation(host) {
    if (typeof C.declarativeNetRequest.getEnabledRulesets !== "function") throw new Error("Enabled header policies could not be checked.");
    const enabled = await C.declarativeNetRequest.getEnabledRulesets();
    if (!Array.isArray(enabled)) throw new Error("Enabled header policies could not be checked.");
    const result = {bounce: false, referrer: enabled.includes("referrer")};
    if (!enabled.includes("bounce")) return result;
    if (!candidateBounceRules) {
      const files = ((LISTS.lists || {}).bounce || {}).files || ["rules/bounce.json"];
      if (!Array.isArray(files) || !files.length || files.length > 64 || files.some(file => !/^rules\/bounce(-[0-9]+)?\.json$/.test(file))) throw new Error("Packaged bounce policy is unavailable.");
      candidateBounceRules = Promise.all(files.map(async file => {
        const response = await fetch(OWN + file);
        if (!response.ok) throw new Error("Packaged bounce policy is unavailable.");
        const rules = await response.json();
        if (!Array.isArray(rules) || rules.length > 10000) throw new Error("Packaged bounce policy is invalid.");
        return rules;
      })).then(groups => groups.flat()).catch(error => { candidateBounceRules = null; throw error; });
    }
    const covers = (domains, name) => Array.isArray(domains) && domains.some(domain => typeof domain === "string" && (name === domain || name.endsWith("." + domain)));
    result.bounce = (await candidateBounceRules).some(rule => rule.action?.type === "modifyHeaders" &&
      rule.action.requestHeaders?.some(header => header.header === "cookie" && header.operation === "remove") &&
      rule.action.responseHeaders?.some(header => header.header === "set-cookie" && header.operation === "remove") &&
      rule.condition?.resourceTypes?.includes("main_frame") && covers(rule.condition.requestDomains, host) && !covers(rule.condition.excludedRequestDomains, host));
    return result;
  }
  const senderTopHost = (sender) => (sender.tab && sender.frameId === 0 && !extensionUrl(sender, "") ? hosts.hostOfUrl(sender.url || sender.tab.url) : null);
  const plain = (rule) => ({...rule, ...(rule.types ? {types: [...rule.types]} : {})});

  function broadcastTab(tabId, host) {
    // A paused site gets no cosmetic rules (its hidden elements come back); its rules return when the pause ends.
    C.tabs.sendMessage(tabId, {type: "rules-changed", rules: pausedUntil(hosts.siteOf(host)) ? [] : store.activeFor(host).cosmeticRules.map(plain)}).catch(() => {});
  }
  /** A pause started or ended: that site's open pages update hiding, ad-slot hiding and link cleaning at once. */
  async function broadcastSite(site) {
    const tabs = await C.tabs.query({url: ["http://*/*", "https://*/*"]});
    for (const tab of tabs) {
      const host = hosts.hostOfUrl(tab.url);
      if (!host || hosts.siteOf(host) !== site) continue;
      broadcastTab(tab.id, host);
      C.tabs.sendMessage(tab.id, {type: "generic", on: !genericOff.has(site) && !pausedUntil(site)}).catch(() => {});
      C.tabs.sendMessage(tab.id, {type: "clean-enabled", on: cleaningOn(site)}).catch(() => {});
    }
  }
  async function broadcast() {
    const tabs = await C.tabs.query({url: ["http://*/*", "https://*/*"]});
    for (const tab of tabs) { const host = hosts.hostOfUrl(tab.url); if (host) broadcastTab(tab.id, host); }
  }

  function listsSummary() {
    return Object.entries(LISTS.lists || {}).map(([id, meta]) => ({id, ...meta}));
  }
  /** Which of the build's block lists Chrome reports switched on: "protection is on" is Chrome's answer, not ours. */
  async function protectionCheck() {
    if (!loaded || policy.state === "pending") return {state: "checking"};
    const resources = ((C.runtime.getManifest().declarative_net_request || {}).rule_resources || []).filter((r) => r.enabled);
    const enabled = new Set(await C.declarativeNetRequest.getEnabledRulesets());
    const expected = [...new Set(resources.map((r) => listKind(r.id)))];
    const missing = [...new Set(resources.filter((r) => !enabled.has(r.id)).map((r) => listKind(r.id)))];
    const entries = Object.values(LISTS.lists || {}).reduce((sum, meta) => sum + (Number(meta.domains) || 0), 0);
    return {state: missing.length || policy.state !== "applied" ? "reduced" : "on", expected: expected.length,
      enabled: expected.length - missing.length, missing: missing.map((id) => (dnr.CATEGORIES[id] && dnr.CATEGORIES[id].label) || id), entries};
  }

  async function handleMessage(message, sender) {
    await ready;
    if (!message || typeof message !== "object") return {error: "Bad message."};
    if (sender.id !== C.runtime.id) return {error: "Unknown sender."};
    if ((!loaded || !restoredSessions) && !["popup-state", "welcome-state", "retry-policy"].includes(message.type)) await apply();
    if (sender.tab && Number.isInteger(sender.tab.id) && sender.frameId === 0 && typeof sender.url === "string") knownTabs.set(sender.tab.id, {id: sender.tab.id, url: sender.url});
    const pageHost = senderTopHost(sender);
    switch (message.type) {
      case "page-rules":
        if (!pageHost) return {rules: []};
        if (pausedUntil(hosts.siteOf(pageHost))) return {site: hosts.siteOf(pageHost), rules: [], generic: false};
        return {site: hosts.siteOf(pageHost), rules: store.activeFor(pageHost).cosmeticRules.map(plain), generic: !genericOff.has(hosts.siteOf(pageHost))};
      case "add-cosmetic": {
        if (!pageHost) return {error: "Not a page."};
        const result = await attempt(() => store.addRule({kind: "cosmetic", site: hosts.siteOf(pageHost), selector: message.selector, note: "Added with Block this element"}));
        if (!result.error) await afterChange();
        return result;
      }
      case "undo-cosmetic": {
        const rule = store.rules.find((r) => r.id === message.id);
        if (!pageHost || !rule || rule.kind !== "cosmetic" || !hosts.inSiteScope(pageHost, rule.site)) return {error: "No such rule."};
        await store.removeRule(rule.id); await afterChange();
        return {ok: true};
      }
      case "guard-config": {
        if (!pageHost) return {clean: false};
        const mode = modeFor(hosts.siteOf(pageHost), pageHost);
        return {clean: cleaningOn(hosts.siteOf(pageHost)), mode, embeds: mode === "strict" || mode === "noscript" ? dnr.EMBEDS.map((e) => ({id: e.id, name: e.name, domains: [...e.domains]})) : []};
      }
      case "cosmetic-style": {
        if (!pageHost || typeof message.on !== "boolean" || !C.scripting || !root.EGCosmeticList) return {error: "Cosmetic stylesheet is unavailable."};
        const details = {target: {tabId: sender.tab.id, frameIds: [0]}, css: root.EGCosmeticList.stylesheet(), origin: "USER"};
        if (message.on) await C.scripting.insertCSS(details); else await C.scripting.removeCSS(details);
        return {ok: true, on: message.on};
      }
      case "load-embed": {
        if (!pageHost || !sender.tab || !Number.isInteger(sender.tab.id)) return {error: "Not a page."};
        const provider = dnr.EMBEDS.find((e) => e.id === message.embed);
        if (!provider) return {error: "Bad message."};
        if (provider.domains.some((name) => crossesIsolation(hosts.siteOf(pageHost), name))) return {error: ISOLATION_REPAIR_ERROR};
        await loadEmbed(message.embed, sender.tab.id, message.cookies === true, hosts.siteOf(pageHost));
        return {ok: true};
      }
      case "unwrap-config": {
        if (!fromUnwrap(sender)) return {error: "Not allowed from a page."};
        return {scannedDirect: modes.scannedDirect};
      }
      case "check-destination": {
        // The unwrap page asks before it opens anything: a destination on the malware and phishing list goes to the
        // warning page, whether it came from a link tracker or from "Open directly".
        if (!fromUnwrap(sender)) return {error: "Not allowed from a page."};
        const url = root.EGLinks.safeDestination(message.url);
        const host = url && hosts.hostOfUrl(url);
        if (!host) return {error: "Not a web address."};
        const threat = await isThreat(host);
        // The page that opens next shows the link tracker it skipped (the DNR match itself may land in the log of the
        // page the click came from, depending on event timing).
        const shown = hosts.hostOfUrl(new URL(sender.url).hash.slice(1));
        if (shown && !threat) {
          let path = "/";
          try { path = new URL(new URL(sender.url).hash.slice(1)).pathname.slice(0, MAX_PATH); } catch { /* keep "/" */ }
          carried.set(sender.tab.id, {at: Date.now(), item: {host: shown, path, type: "main_frame", list: "links", ruleId: null, count: 1}});
        }
        return {ok: true, threat};
      }
      case "scanner-continue": {
        if (!fromUnwrap(sender)) return {error: "Not allowed from a page."};
        const shown = scannerShownBy(sender);
        // The page names the link it showed; if the address changed since, the user agreed to something else.
        if (!shown || message.url !== shown) return {error: "The address changed after this page loaded. Reload it and read it again."};
        const host = hosts.hostOfUrl(shown);
        if (!host) return {error: "Bad message."};
        await addScannerPass(host, sender.tab.id, shown);
        await schedule();
        const scanner = root.EGLinks.scannerOf(shown);
        if (agg && learningOn() && scanner && root.EGLinks.EMAIL_TRACKERS.includes(scanner) && siteOfUrl(shown)) {
          telemetryApi.email(agg, {party: siteOfUrl(shown), outcome: "opened"});
          saveAggSoon();
        }
        return {ok: true};
      }
      case "unmatched-email-candidate": {
        // Only our top-level interstitial may release its own original URL, and
        // only after the full strict recognizers prove it is not a known tracker
        // or security scanner. Never turn a shorter DNR pattern into a verdict.
        if (!fromUnwrap(sender)) return {error: "Not allowed from a page."};
        let shown;
        try { shown = new URL(sender.url).hash.slice(1); } catch { return {error: "Bad address."}; }
        const L = root.EGLinks;
        if (message.url !== shown || !L.emailCandidateOf(shown) || L.scannerOf(shown) || L.wrapperOf(shown) || !L.safeDestination(shown)) {
          return {error: "The address is not an unmatched email candidate."};
        }
        const host = hosts.hostOfUrl(shown);
        if (!host || await isThreat(host)) return {error: "This host is on the threat list."};
        let rule;
        try { rule = dnr.emailCandidatePassRule(PASS_BASE, host, sender.tab.id, shown); } catch { return {error: "This link needs an explicit choice.", explicitChoice: true}; }
        if (typeof C.declarativeNetRequest.isRegexSupported !== "function") return {error: "Chrome cannot validate an exact navigation exception.", explicitChoice: true};
        const support = await C.declarativeNetRequest.isRegexSupported({regex: rule.condition.regexFilter, isCaseSensitive: true, requireCapturing: false});
        if (!support || support.isSupported !== true) return {error: "Chrome cannot represent this exact navigation exception.", explicitChoice: true};
        let sanitation;
        try { sanitation = await candidateSanitation(host); } catch { return {error: "Baseline header protection could not be checked.", explicitChoice: true}; }
        await addScannerPass(host, sender.tab.id, shown, true, sanitation);
        await schedule();
        return {ok: true};
      }
      case "links-cleaned": {
        const n = Number(message.count);
        if (!pageHost || !Number.isInteger(n) || n < 1 || n > 100) return {error: "Bad message."};
        bump("links", sender.tab.id, n);
        return {ok: true};
      }
      case "warning-info": {
        if (!fromWarning(sender)) return {error: "Not allowed from a page."};
        const meta = (LISTS.lists || {})[message.list] || null;
        return {list: meta, minutes: CONTINUE_MINUTES};
      }
      case "continue-once": {
        if (!fromWarning(sender)) return {error: "Not allowed from a page."};
        if (sender.frameId !== 0) return {error: "The warning page cannot continue from inside a frame."};
        const target = dnr.parseWarning(sender.url);
        if (!target) return {error: "Nothing to continue to."};
        // The page names the address it showed; if the fragment changed since, the user agreed to something else.
        if (message.url !== target.url) return {error: "The address changed after this page loaded. Reload it and read it again."};
        if (!(await isThreat(target.host))) return {error: "That site is not on the malware and phishing list."};
        await addContinue(target.host, sender.tab.id);
        return {ok: true, url: target.url};
      }
    }
    if (!fromPopup(sender) && !(fromWelcome(sender) && WELCOME_TYPES.has(message.type))) return {error: "Not allowed from a page."};
    switch (message.type) {
      case "welcome-state":
        return {check: await protectionCheck(), requestedDefaultMode: modes.defaultMode, consent: await consentOn(),
          learning: learnerApi ? !((await learnerLoaded) || {}).off : null};
      case "retry-policy": {
        await apply(); await broadcast();
        return {ok: true, policy: {...policy}, coverage: LISTS.coverage || {complete: false, missing: ["build metadata"]}};
      }
      case "prepare-strict-site": {
        if (!Number.isInteger(message.tabId) || message.tabId < 0 || typeof message.tabUrl !== "string") return {error: "Open a web page first."};
        const tab = (await readTabs()).find((entry) => entry.id === message.tabId);
        if (!tab || tab.url !== message.tabUrl) return {error: "The tab changed. Reopen the popup before preparing this site."};
        const host = hosts.hostOfUrl(tab.url), site = hosts.siteOf(host);
        if (!preparedHostScope(site, host)) return {error: "This address cannot be prepared safely with Chrome's domain conditions.", preparation: preparationForUrl(tab.url)};
        // The actual open tab is already an authoritative preparation context;
        // this manual action creates no persistent or inactive-site permission.
        await apply();
        const preparation = preparationFor(site, host);
        if (preparation.state !== "prepared") return {error: "Strict site policy was not confirmed. Consult the policy receipt.", preparation};
        return {ok: true, preparation};
      }
      case "popup-state": {
        const host = hosts.hostOfUrl(message.tabUrl);
        const lists = listsSummary();
        if (!host) return {site: null, lists, policy: {...policy}, preparation: preparationForUrl(message.tabUrl), coverage: LISTS.coverage || {complete: false, missing: ["build metadata"]},
          mode: modeFor(null), siteMode: null, defaultMode: applied ? applied.modes.defaultMode : "unknown", requestedMode: modes.defaultMode, requestedDefaultMode: modes.defaultMode,
          learning: await learnerSummary(), week: await weekTotals(), consent: {on: await consentOn(), tab: null}};
        const now = Date.now();
        const active = store.activeFor(host);
        const report = await blockedReport(message.tabId);
        return {
          host, site: hosts.siteOf(host), lists, ...report, generic: !genericOff.has(hosts.siteOf(host)),
          rebuilt: Boolean((await C.storage.session.get("rebuilt").catch(() => ({}))).rebuilt),
          requestRules: active.requestRules.map(plain), cosmeticRules: active.cosmeticRules.map(plain),
          exceptions: active.exceptions.filter((e) => e.tabId === message.tabId).map((e) => ({...e, msLeft: Math.max(0, e.expiresAt - now)})),
          types: rulesApi.RESOURCE_TYPES,
          categories: Object.fromEntries(Object.entries(dnr.CATEGORIES).filter(([, v]) => v.label).map(([k, v]) => [k, v.label])),
          policy: {...policy}, coverage: LISTS.coverage || {complete: false, missing: ["build metadata"]},
          preparation: preparationFor(hosts.siteOf(host), host),
          isolation: isolationFor(hosts.siteOf(host), host),
          mode: modeFor(hosts.siteOf(host), host), siteMode: applied ? applied.modes.sites[hosts.siteOf(host)] || null : null, defaultMode: applied ? applied.modes.defaultMode : "unknown",
          requestedMode: savedModeFor(hosts.siteOf(host)), requestedDefaultMode: modes.defaultMode,
          paused: pausedUntil(hosts.siteOf(host)), resumeMode: savedModeFor(hosts.siteOf(host)),
          strictAllowed: [...(applied && applied.modes.allowHosts[hosts.siteOf(host)] || [])],
          scannedDirect: modes.scannedDirect,
          cleaning: {on: cleaningOn(hosts.siteOf(host)), links: await countsReady.then(() => counts.links.get(message.tabId) || 0),
            cookies: counts.cookies.get(hosts.siteOf(host)) || 0},
          learning: await learnerSummary(), week: await weekTotals(),
          consent: {on: await consentOn(), tab: await tabConsent(message.tabId)},
        };
      }
      case "set-clean": {
        const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
        if (!site || !hosts.canScopeSite(site) || typeof message.on !== "boolean") return {error: "Bad message."};
        const off = new Set(modes.cleanOff);
        if (message.on) off.delete(site); else if (off.size < MAX_MODE_SITES) off.add(site); else return {error: "Too many sites."};
        modes.cleanOff = [...off].sort();
        await saveModes(); await apply();
        const tabs = await C.tabs.query({url: ["http://*/*", "https://*/*"]});
        for (const t of tabs) if (hosts.siteOf(hosts.hostOfUrl(t.url) || "") === site) C.tabs.sendMessage(t.id, {type: "clean-enabled", on: message.on}).catch(() => {});
        return {ok: true, on: message.on};
      }
      case "copy-clean": return copyClean(message.url, message.tabUrl);
      case "pause-site": case "resume-site": {
        const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
        if (!site || !hosts.canScopeSite(site)) return {error: "Open a web page with a safely scoped registrable site first."};
        if (message.type === "pause-site") {
          if (isolationSelected(site)) return {error: "Isolation cannot be paused. Choose another site mode explicitly to relax it."};
          // Fixed length; a running pause is not extended (Resume, then Pause again, starts a new one).
          if (requestedPausedUntil(site)) return {error: "This site is already paused.", until: requestedPausedUntil(site)};
          await endPauses();
          if (Object.keys(pauses).length >= MAX_PAUSES) return {error: "Too many sites are paused."};
          pauses[site] = Date.now() + PAUSE_MINUTES * 60000;
        } else {
          if (!(site in pauses)) return {ok: true, site, until: null};
          delete pauses[site];
        }
        await savePauses(); await apply(); await broadcastSite(site);
        if (message.type === "pause-site") noteBreakage(site, "pause");
        return {ok: true, site, until: pausedUntil(site)};
      }
      case "set-scanned-direct": {
        if (typeof message.on !== "boolean") return {error: "Bad message."};
        modes.scannedDirect = message.on;
        await saveModes(); await apply();
        return {ok: true, on: modes.scannedDirect};
      }
      case "set-mode": {
        const host = hosts.hostOfUrl(message.tabUrl), site = hosts.siteOf(host || "");
        if (!site || !hosts.canScopeSite(site)) return {error: "Open a web page with a safely scoped registrable site first."};
        if (message.mode !== "default" && !dnr.SITE_MODES.includes(message.mode)) return {error: "Bad message."};
        if (message.mode === "isolated" && !preparedHostScope(site, host)) return {error: "This address cannot be isolated safely with Chrome's domain conditions."};
        if (message.mode === "default") delete modes.sites[site];
        else if (Object.keys(modes.sites).length >= MAX_MODE_SITES && !modes.sites[site]) return {error: "Too many sites have their own mode."};
        else modes.sites[site] = message.mode;
        await saveModes({clearPauseSite: message.mode === "isolated" ? site : null}); await apply();
        if (message.mode === "relaxed") noteBreakage(site, "relax");
        // Rules cannot see what a service worker answers from its cache: clear the site's workers and caches.
        const mode = modeFor(site);
        const cleared = mode === "noscript" || mode === "strict" ? await clearWorkers(site).catch(() => ({ok: false, origins: []})) : null;
        await broadcastSite(site);
        return {ok: true, site, mode, cleared, isolation: isolationFor(site, host)};
      }
      case "set-default-mode": {
        if (message.mode !== "standard" && message.mode !== "strict") return {error: "Bad message."};
        modes.defaultMode = message.mode;
        await saveModes(); await apply();
        return {ok: true, defaultMode: modes.defaultMode};
      }
      case "strict-allow": case "strict-unallow": {
        const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
        const target = hosts.normalizeHost(message.host);
        if (!site || !hosts.canScopeSite(site) || !target || hosts.isSuffixLike(target)) return {error: "Choose a hostname below a public suffix."};
        if (message.type === "strict-allow" && crossesIsolation(site, target)) return {error: ISOLATION_REPAIR_ERROR};
        if (message.type === "strict-allow" && !modes.allowHosts[site] && Object.keys(modes.allowHosts).length >= MAX_MODE_SITES) return {error: "Too many sites have allowed hosts."};
        if (message.type === "strict-allow" && await isThreat(target)) return {error: "This host is on the malware and phishing list; it cannot be allowed from here."};
        const list = new Set(modes.allowHosts[site] || []);
        if (message.type === "strict-allow") { if (list.size >= MAX_ALLOWED_HOSTS) return {error: "Too many allowed hosts for this site."}; list.add(target); }
        else list.delete(target);
        if (list.size) modes.allowHosts[site] = [...list].sort(); else delete modes.allowHosts[site];
        await saveModes(); await apply();
        if (message.type === "strict-allow") noteBreakage(site, "allow", target, {always: true});
        return {ok: true};
      }
      case "add-request-rule": {
        const host = hosts.hostOfUrl(message.tabUrl);
        if (!host) return {error: "Open a web page first."};
        const result = await attempt(() => store.addRule({kind: "request", site: hosts.siteOf(host), host: message.host, path: message.path, types: message.types, action: "block"}));
        if (!result.error) {
          await afterChange();
          // A block the user chose is a positive label for the learning store, not breakage.
          if (agg && learningOn() && hosts.normalizeHost(message.host)) { telemetryApi.feedback(agg, {host: hosts.normalizeHost(message.host), signal: "user_block", site: hosts.siteOf(host)}); saveAggSoon(); }
        }
        return result;
      }
      case "learner-undo": {
        const party = hosts.siteOf(hosts.normalizeHost(message.host) || "");
        if (!learnerApi || !party) return {error: "Not a learned tracker."};
        await learnerLoaded;
        if (!learnerApi.undo(learnerState, party)) return {error: "Not a learned tracker."};
        if (tiersApi && learning) tiersApi.undo(learning.tiers, tiersApi.keyOf("party", party));
        noteUndo(party, message.tabUrl, "party");
        saveLearner(true); await afterChange();
        return {ok: true};
      }
      case "learned-undo": {
        // A learned link decoration, first-party cookie or classifier address: never acts or is learned again.
        if (!tiersApi || !["param", "cookie", "url"].includes(message.kind) || typeof message.subject !== "string") return {error: "Not a learned decision."};
        await learnerLoaded;
        const key = tiersApi.keyOf(message.kind, message.subject);
        if (!tiersApi.get(learning.tiers, key)) return {error: "Not a learned decision."};
        // Feedback names a host: the address's host, the cookie's recipient, or (a link parameter) the site it was undone on.
        const undoHost = message.kind === "url" ? message.subject.split("/")[0]
          : message.kind === "cookie" ? ((learning.fpCookies.names[message.subject] || {}).party || null)
          : (typeof message.tabUrl === "string" ? siteOfUrl(message.tabUrl) : null);
        tiersApi.undo(learning.tiers, key);
        if (message.kind === "param" && decoApi) decoApi.undo(learning.decorations, message.subject);
        if (message.kind === "cookie" && fpApi) fpApi.undo(learning.fpCookies, message.subject);
        noteUndo(undoHost, message.tabUrl, `${message.kind} ${message.subject}`.slice(0, 120));
        saveLearner(true); await afterChange();
        return {ok: true};
      }
      case "consent-set": {
        if (typeof message.on !== "boolean") return {error: "Bad request."};
        await C.storage.local.set({[CONSENT_KEY]: message.on ? {} : {off: true}});
        consentPrefs = null;
        return {ok: true};
      }
      case "learner-set": {
        if (!learnerApi || typeof message.on !== "boolean") return {error: "Bad request."};
        await learnerLoaded;
        if (message.on) delete learnerState.off; else learnerState.off = true;
        saveLearner(true);
        return {ok: true};
      }
      case "remove-rule": { const ok = await store.removeRule(message.id); if (ok) await afterChange(); return {ok}; }
      case "set-generic": {
        const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
        if (!site || !hosts.canScopeSite(site)) return {error: "Open a web page with a safely scoped registrable site first."};
        if (typeof message.on !== "boolean") return {error: "Bad message."};
        const next = new Set(genericOff);
        if (message.on) next.delete(site);
        else if (next.size < MAX_GENERIC_OFF) next.add(site);
        else return {error: "Too many sites have ad-slot hiding switched off."};
        await C.storage.local.set({[GENERIC_KEY]: [...next].sort()});
        genericOff = next;
        const tabs = await C.tabs.query({url: ["http://*/*", "https://*/*"]});
        for (const tab of tabs) {
          if (hosts.siteOf(hosts.hostOfUrl(tab.url) || "") === site) C.tabs.sendMessage(tab.id, {type: "generic", on: message.on}).catch(() => {});
        }
        return {ok: true, site, on: message.on};
      }
      case "add-exception": {
        const host = hosts.hostOfUrl(message.tabUrl);
        if (!host) return {error: "Open a web page first."};
        if (!Number.isInteger(message.tabId) || message.tabId < 0) return {error: "An endpoint repair needs its source tab."};
        const source = (await readTabs()).find((tab) => tab.id === message.tabId);
        if (!source || !hosts.inSiteScope(hosts.hostOfUrl(source.url || ""), hosts.siteOf(host))) return {error: "The source tab changed. Reload the popup before allowing this resource."};
        if (message.resourceType === "main_frame") return {error: "Navigations are allowed with Continue on the warning page."};
        const target = hosts.normalizeHost(message.host);
        if (target && await isThreat(target)) return {error: "This host is on the malware and phishing list; it cannot be allowed from here."};
        const site = hosts.siteOf(host);
        if (target && crossesIsolation(site, target)) return {error: ISOLATION_REPAIR_ERROR};
        const manual = store.rules.find((r) => r.kind === "request" && r.action === "block" && r.host === target && hosts.inSiteScope(host, r.site) &&
          r.types.some((type) => (dnr.TYPE_MAP[type] || []).some((mapped) => (dnr.EXCEPTION_TYPE_MAP[message.resourceType] || []).includes(mapped))) &&
          new RegExp(dnr.endpointRegex(r.host, r.path)).test(`https://${target}${message.path}`) &&
          (r.party === "any" || !r.party || (r.party === "third") === hosts.isThirdParty(target, site)));
        if (manual) return {error: "Your manual block still denies this endpoint. Remove that block explicitly before allowing the resource."};
        const minutes = Math.min(message.minutes, EXCEPTION_MINUTES_MAX);
        const result = await attempt(() => store.addException({site: hosts.siteOf(host), host: message.host, path: message.path, type: message.resourceType, minutes, tabId: message.tabId}));
        if (!result.error) {
          await afterChange();
          if (!store.exceptions.some((exc) => exc.id === result.value.id)) return {error: "The source tab changed or the permission was revoked before it could be applied."};
          noteBreakage(site, "exception", target);
        }
        return result;
      }
      case "remove-exception": { const ok = await dropEndpointsNow((exc) => exc.id === message.id); if (ok) await broadcast(); return {ok}; }
      default: return {error: "Unknown message."};
    }
  }

  async function handlePrivacy(message, sender) {
    if (!sender || sender.id !== C.runtime.id || sender.url !== `${OWN}privacy.html` || sender.frameId !== 0) return {error: "Browser privacy controls are available only from their settings page."};
    if (message.type.startsWith("browser-privacy-hardening-")) {
      const allowedKeys = message.type === "browser-privacy-hardening-apply" ? ["type", "enabled"] : ["type"];
      if (Object.keys(message).some(key => !allowedKeys.includes(key))) return {error: "Client Hints messages accept only their fixed control choice."};
      switch (message.type) {
        case "browser-privacy-hardening-status": return serial(hardeningStatus);
        case "browser-privacy-hardening-apply": return serial(() => setHardeningNow(message.enabled));
        case "browser-privacy-hardening-retry": return serial(retryHardeningNow);
        case "browser-privacy-hardening-release": return serial(() => setHardeningNow(false));
        default: return {error: "Unknown Client Hints message."};
      }
    }
    if (!browserPrivacy) return {error: "Browser privacy controls are unavailable."};
    switch (message.type) {
      case "browser-privacy-status": return browserPrivacy.status();
      case "browser-privacy-apply": return browserPrivacy.apply(message.selected);
      case "browser-privacy-retry": return browserPrivacy.retry();
      case "browser-privacy-release": return browserPrivacy.release();
      default: return {error: "Unknown browser privacy message."};
    }
  }

  function handle(message, sender) {
    // Separate authority and queue: DNR/storage recovery cannot block the exact
    // extension-owned privacy page's independent profile-control receipt.
    if (message && typeof message.type === "string" && message.type.startsWith("browser-privacy-")) return handlePrivacy(message, sender);
    // Consent automation messages are frequent and need no policy queue.
    if (message && CONSENT_TYPES.has(message.type)) return consentHandle(message, sender);
    // One queue owns all intent mutations and reconciliation. An event cannot
    // publish a half-saved message preference or overwrite a simultaneous edit.
    return serial(() => handleMessage(message, sender));
  }

  async function attempt(fn) {
    try { const value = await fn(); return {ok: true, value: plain(value)}; } catch (error) {
      if (error instanceof rulesApi.RuleError) return {error: error.message};
      throw error;
    }
  }

  async function afterChange() { await apply(); await broadcast(); }

  /** A pause, Relaxed switch, timed exception or allow from the popup: breakage when it follows a block on that site. */
  function noteBreakage(site, signal, host = null, {always = false} = {}) {
    const recent = recentBlocks(site);
    if (!recent.length && !always) return;
    const involved = host ? [host] : recent.map((b) => b.host);
    const ago = recent.length ? Math.round((Date.now() - recent[recent.length - 1].at) / 1000) : null;
    learnerLoaded.then(() => breakageSignal(site, signal, {hosts: involved, detail: ago === null ? null : `${ago} s after a block`})).catch(() => {});
  }
  function noteUndo(host, tabUrl, kind) {
    if (!agg || typeof host !== "string" || !host) return;
    const site = typeof tabUrl === "string" ? siteOfUrl(tabUrl) : null;
    telemetryApi.feedback(agg, {host, signal: "undo", site, detail: `learned ${kind}`.replace(/[^\x20-\x7e]/g, "?")});
    saveAggSoon();
  }
  async function learnerSummary() {
    if (!learnerApi) return null;
    const state = (await learnerLoaded) || learnerApi.createState();
    const counts = tiersApi && learning ? tiersApi.counts(learning.tiers) : {shadow: 0, active: 0, demoted: 0, undone: 0};
    return {on: !state.off, counts,
      learned: learnerApi.learned(state).map(({party, action, sites, why}) => ({party, action, sites: sites.length, why, ...decisionState("party", party)})),
      decorations: decoApi && learning ? decoApi.learned(learning.decorations).map(({name, sites, why}) => ({name, sites: sites.length, why, ...decisionState("param", name)})) : [],
      cookies: fpApi && learning ? fpApi.learned(learning.fpCookies).map(({name, party, sites}) => ({name, party, sites: sites.length, ...decisionState("cookie", name)})) : [],
      urls: [...urlIndex.keys()].map((subject) => ({subject, ...decisionState("url", subject)})).filter((u) => u.state === "acting" || u.state === "stopped").slice(0, 50),
      urlCount: urlIndex.size};
  }

  // Chrome's onMessage needs sendResponse + `return true` for async replies.
  C.runtime.onMessage.addListener((message, sender, sendResponse) => {
    handle(message, sender).then(sendResponse, (error) => sendResponse({error: String(error && error.message || error)}));
    return true;
  });
  // learning: for the real-Chrome check, which runs a tick at a chosen time (a week on) and sends telemetry at once.
  const learningHooks = Object.freeze({tick: (now) => learningTick(now), flush: () => flushTelemetry(), loaded: () => learnerLoaded.then(() => true),
    state: () => JSON.parse(JSON.stringify({tiers: learning && learning.tiers, decorations: learning && learning.decorations, fpCookies: learning && learning.fpCookies})),
    age: (days) => learnerLoaded.then(() => { if (tiersApi && learning) tiersApi.age(learning.tiers, days * 86400000); return true; })});
  root.__EGBackground = Object.freeze({store, ready, handle, sync, onMatched, tabLog, learning: learningHooks, continues, reloadIfRebuilt, onCookie, copyClean, cleanLink, counts, get sources() { return sources; }, get pauses() { return {...pauses}; }, get policy() { return {...policy}; }, get grants() { return grants.map(clone); }});
})(globalThis);
