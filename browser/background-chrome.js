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

  // ---- learning layer (worker/learning.js; docs/learning-system.md) ----
  // Created here, before anything else registers a listener, exactly where its listeners were registered inline.
  const learn = root.EGWorkerLearning.create({chrome: C, hosts, sync: () => sync()});
  const {learnerApi, tiersApi, telemetryApi, decoApi, fpApi, LEARN_ALARM, EMAIL_DIRECT,
    tabTop, partyCookie, matchedCategory, urlIndex, fpMemory, learnerLoaded, saveLearner, saveAggSoon, learningOn, countWeek, weekTotals,
    siteOfHost, siteOfUrl, fired, recentBlocks, breakageSignal, flushTelemetry, learningTick, decisionState} = learn;
  // ---- cookie prompts (worker/consent.js): rejected, then read back from what the site saved ------------------
  const consent = root.EGWorkerConsent.create({chrome: C, hosts, whenReady: () => ready, ownUrl: OWN,
    autoconsent: root.EGAutoconsent || null, verify: root.EGConsentVerify || null, isPaused: (site) => pausedUntil(site), onOutcome: consentResult});
  /** What a consent outcome means here: this week's counts for the popup and, with learning on, the learning store's row. */
  function consentResult(url, outcome) {
    if (outcome === "rejected") countWeek("consent_rejected");
    if (outcome === "stored_accept_fixed") countWeek("consent_corrected");
    if (outcome === "confirmed") { countWeek("consent_confirmed"); return; }
    const site = typeof url === "string" ? siteOfUrl(url) : null;
    if (!site || !learn.agg || !learningOn()) return;
    telemetryApi.consent(learn.agg, {site, outcome});
    saveAggSoon();
  }

  const store = new RuleStore({persist: {
    load: async () => (await C.storage.local.get(KEY))[KEY],
    save: (value) => C.storage.local.set({[KEY]: value}),
  }});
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
  const pausedUntil = (site) => (site && pol.applied && pol.applied.effectiveModes.sites[site] !== "isolated" && pol.applied.pauses[site]) || null;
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
    const mode = pol.applied ? ((site && pol.applied.effectiveModes.sites[site]) || pol.applied.effectiveModes.defaultMode) : "unknown";
    return mode === "isolated" && !preparedHostScope(site, topHost) ? "unknown" : mode;
  };
  const cleaningOn = (site) => !(site && pol.applied && pol.applied.effectiveModes.cleanOff.includes(site));
  const isolationSelected = (site, includeApplied = true) => {
    const key = hosts.siteOf(site);
    return Boolean(key && (modes.sites[key] === "isolated" || includeApplied && pol.applied && pol.applied.effectiveModes.sites[key] === "isolated"));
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
      if (!learn.learning) await learnerLoaded;
      // Only cookies of sites open in a tab are first party anywhere; third-party cookie churn must not evict them.
      if (learningOn() && [...tabTop.values()].includes(site)) fpApi.noteCookie(fpMemory, {site, name: c.name, value: c.value, domain: c.domain, httpOnly: c.httpOnly});
      if (fpApi.applies(learn.learning.fpCookies, {name: c.name, site, httpOnly: c.httpOnly})) {
        const tier = fired(tiersApi.keyOf("cookie", c.name), site, -1, (learn.learning.fpCookies.names[c.name] || {}).party || site, Date.now());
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

  // ---- "Copy clean link" (worker/copy-link.js) ----
  const {cleanLink, copyClean} = root.EGWorkerCopyLink.create({chrome: C, hosts, links: root.EGLinks || null, params: root.EGParams || null});
  // Bounce tracking: cookies a redirector newly set while sending you on to another site go when the navigation ends.
  root.EGWorkerBounce.create({chrome: C, hosts, exempt: (host) => dnr.bounceExempt(host),
    standsDown: (site) => savedModeFor(site) === "relaxed" || Boolean(pausedUntil(site))});

  // ---- reconciled browser policy (worker/policy.js) ----
  // Created here, where its section stood: it starts the first reconciliation (`ready`) once this script has been evaluated.
  const pol = root.EGWorkerPolicy.create({chrome: C, hosts, dnr, lists: LISTS, ownUrl: OWN, hardeningApi, store, learn,
    shared: {get modes() { return modes; }, set modes(value) { modes = value; }, get pauses() { return pauses; }, set pauses(value) { pauses = value; }},
    ALARM, CONTINUE_MINUTES, CONTINUE_BASE, EMBED_BASE, PASS_BASE, PASS_MS,
    loadGenericOff, loadModes, saveModes, loadPauses, savePauses, effectiveModes, crossesIsolation, retireNoise, isThreat, broadcastSite});
  const {RECOVERY_ALARM, EMBED_MS, policy, knownTabs, prewarmContexts, clone, noteError, serial, sync, ready, apply, schedule, readTabs,
    hardeningStatus, setHardeningNow, retryHardeningNow, preparedHostScope, preparationFor, preparationForUrl, isolationFor, prewarm,
    saveEndpointRevocations, continues, changeGrantsNow, changeGrants, dropEndpointsNow, dropEndpoints, nextGrantId, addContinue, dropContinues} = pol;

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

  // ---- per-tab blocked log (worker/blocked-log.js; unpacked builds report matches through onRuleMatchedDebug) ----
  const blocked = root.EGWorkerBlockedLog.create({chrome: C, hosts, dnr, ownUrl: OWN, listOf});
  const importedCosmetic = root.EGWorkerImportedCosmetic.create({chrome: C, cosmetic: root.EGCosmeticList || null});

  // A large list is split across rulesets "threats", "threats-2", …; they are one list to the user.
  function listKind(rulesetId) { return typeof rulesetId === "string" ? rulesetId.replace(/-[0-9]+$/, "") : rulesetId; }

  function listOf(rule) {
    // Allow rules (your allow rules, timed exceptions, the lists' own exceptions, Relaxed sites) and header changes
    // also report matches; they blocked nothing.
    if (rule.rulesetId === "_dynamic") {
      if (Object.prototype.hasOwnProperty.call(pol.modeKinds, rule.ruleId)) return pol.modeKinds[rule.ruleId] ? {list: pol.modeKinds[rule.ruleId]} : null;
      return pol.allowIds.has(rule.ruleId) ? null : {list: "user", ruleId: pol.sources[rule.ruleId] || null};
    }
    if (rule.rulesetId === "_session") return null;
    const list = dnr.categoryOf(rule.rulesetId);
    return list ? {list} : null;
  }

  async function onMatched(info) {
    const {request, rule} = info;
    if (!request || request.tabId === undefined || request.tabId < 0) return;
    // A cleaned navigation (parameters removed or a redirector unwrapped) counts as a cleaned link.
    if (rule.rulesetId === "params" || rule.rulesetId === "links" || (rule.rulesetId === "_dynamic" && pol.decorationIds.has(rule.ruleId))) bump("links", request.tabId);
    const source = listOf(rule);
    // Email click trackers (core/links.js): a tracker carrying its destination opens it directly; an opaque one stops on
    // the page that names the service.
    if (rule.rulesetId === "links" && request.type === "main_frame") {
      const L = root.EGLinks, scanner = L.scannerOf(request.url), wrapper = scanner ? null : L.wrapperOf(request.url);
      const outcome = scanner && L.EMAIL_TRACKERS.includes(scanner) ? "stopped" : wrapper && EMAIL_DIRECT.has(wrapper.id) ? "direct" : null;
      if (outcome) countWeek(`email_${outcome}`);
      const party = outcome && learn.agg && learningOn() && siteOfUrl(request.url);
      if (party) { telemetryApi.email(learn.agg, {party, outcome}); saveAggSoon(); }
    }
    // The learning layer's block count names the list (onErrorOccurred does not say which rule blocked a request).
    if (source && request.requestId) {
      if (matchedCategory.size >= 1000) matchedCategory.clear();
      matchedCategory.set(request.requestId, source.list);
    }
    if (!source) return;
    await blocked.record(request, source);
  }

  function retireTab(tabId) {
    if (!Number.isInteger(tabId) || tabId < 0) return Promise.resolve();
    // A page message or prewarm may already be waiting behind a slow rule API.
    // Final deletion must run after those earlier writers, in their same queue;
    // deleting synchronously in onRemoved lets them resurrect a retired context.
    return serial(async () => {
      knownTabs.delete(tabId);
      prewarmContexts.delete(tabId);
      const forgotten = blocked.forget(tabId);
      counts.links.delete(tabId);
      await forgotten;
      await saveEndpointRevocations(store.exceptions.filter((entry) => entry.tabId !== tabId));
      pol.grants = pol.grants.filter((entry) => entry.tabId !== tabId);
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
    if (info.status === "loading") blocked.reset(tabId, (tab && tab.url) || info.url).catch(() => {});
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
    const before = pol.applied ? Object.keys(pol.applied.pauses) : [];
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
  /**
   * Which baseline header rules an exact email-candidate pass must carry: the ones Chrome would have applied to this
   * navigation without it. Read from the enabled rulesets and the packaged bounce rules' domains, never from a page.
   */
  async function candidateSanitation(host) {
    if (typeof C.declarativeNetRequest.getEnabledRulesets !== "function") throw new Error("Enabled header policies could not be checked.");
    const enabled = await C.declarativeNetRequest.getEnabledRulesets();
    if (!Array.isArray(enabled)) throw new Error("Enabled header policies could not be checked.");
    return {bounce: enabled.includes("bounce") && dnr.bounceCovers(host, await packagedBounceRules()), referrer: enabled.includes("referrer")};
  }
  /** The packaged bounce rules, read for each pass (one per click) and not kept. */
  async function packagedBounceRules() {
    const files = ((LISTS.lists || {}).bounce || {}).files || ["rules/bounce.json"];
    if (!Array.isArray(files) || !files.length || files.length > 64 || files.some(file => !/^rules\/bounce(-[0-9]+)?\.json$/.test(file))) throw new Error("Packaged bounce policy is unavailable.");
    const groups = await Promise.all(files.map(async file => {
      const response = await fetch(OWN + file);
      if (!response.ok) throw new Error("Packaged bounce policy is unavailable.");
      const rules = await response.json();
      if (!Array.isArray(rules) || rules.length > 10000) throw new Error("Packaged bounce policy is invalid.");
      return rules;
    }));
    return groups.flat();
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
    if (!pol.loaded || policy.state === "pending") return {state: "checking"};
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
    if ((!pol.loaded || !pol.restoredSessions) && !["popup-state", "welcome-state", "retry-policy"].includes(message.type)) await apply();
    if (sender.tab && Number.isInteger(sender.tab.id) && sender.frameId === 0 && typeof sender.url === "string") knownTabs.set(sender.tab.id, {id: sender.tab.id, url: sender.url});
    const pageHost = senderTopHost(sender);
    switch (message.type) {
      case "page-rules":
        if (!pageHost) return {rules: []};
        if (pausedUntil(hosts.siteOf(pageHost))) return {site: hosts.siteOf(pageHost), rules: [], generic: false};
        return {site: hosts.siteOf(pageHost), rules: store.activeFor(pageHost).cosmeticRules.map(plain), generic: !genericOff.has(hosts.siteOf(pageHost)),
          scoped: await importedCosmetic.forHost(pageHost)};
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
          try { path = new URL(new URL(sender.url).hash.slice(1)).pathname; } catch { /* keep "/" */ }
          blocked.carry(sender.tab.id, {host: shown, path, type: "main_frame", list: "links", ruleId: null, count: 1});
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
        if (learn.agg && learningOn() && scanner && root.EGLinks.EMAIL_TRACKERS.includes(scanner) && siteOfUrl(shown)) {
          telemetryApi.email(learn.agg, {party: siteOfUrl(shown), outcome: "opened"});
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
        return {check: await protectionCheck(), requestedDefaultMode: modes.defaultMode, consent: await consent.on(),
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
          mode: modeFor(null), siteMode: null, defaultMode: pol.applied ? pol.applied.modes.defaultMode : "unknown", requestedMode: modes.defaultMode, requestedDefaultMode: modes.defaultMode,
          learning: await learnerSummary(), week: await weekTotals(), consent: {on: await consent.on(), tab: null}};
        const now = Date.now();
        const active = store.activeFor(host);
        const report = await blocked.report(message.tabId);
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
          mode: modeFor(hosts.siteOf(host), host), siteMode: pol.applied ? pol.applied.modes.sites[hosts.siteOf(host)] || null : null, defaultMode: pol.applied ? pol.applied.modes.defaultMode : "unknown",
          requestedMode: savedModeFor(hosts.siteOf(host)), requestedDefaultMode: modes.defaultMode,
          paused: pausedUntil(hosts.siteOf(host)), resumeMode: savedModeFor(hosts.siteOf(host)),
          strictAllowed: [...(pol.applied && pol.applied.modes.allowHosts[hosts.siteOf(host)] || [])],
          scannedDirect: modes.scannedDirect,
          cleaning: {on: cleaningOn(hosts.siteOf(host)), links: await countsReady.then(() => counts.links.get(message.tabId) || 0),
            cookies: counts.cookies.get(hosts.siteOf(host)) || 0},
          learning: await learnerSummary(), week: await weekTotals(),
          consent: {on: await consent.on(), tab: await consent.tab(message.tabId)},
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
          if (learn.agg && learningOn() && hosts.normalizeHost(message.host)) { telemetryApi.feedback(learn.agg, {host: hosts.normalizeHost(message.host), signal: "user_block", site: hosts.siteOf(host)}); saveAggSoon(); }
        }
        return result;
      }
      case "learner-undo": {
        const party = hosts.siteOf(hosts.normalizeHost(message.host) || "");
        if (!learnerApi || !party) return {error: "Not a learned tracker."};
        await learnerLoaded;
        if (!learnerApi.undo(learn.learnerState, party)) return {error: "Not a learned tracker."};
        if (tiersApi && learn.learning) tiersApi.undo(learn.learning.tiers, tiersApi.keyOf("party", party));
        noteUndo(party, message.tabUrl, "party");
        saveLearner(true); await afterChange();
        return {ok: true};
      }
      case "learned-undo": {
        // A learned link decoration, first-party cookie or classifier address: never acts or is learned again.
        if (!tiersApi || !["param", "cookie", "url"].includes(message.kind) || typeof message.subject !== "string") return {error: "Not a learned decision."};
        await learnerLoaded;
        const key = tiersApi.keyOf(message.kind, message.subject);
        if (!tiersApi.get(learn.learning.tiers, key)) return {error: "Not a learned decision."};
        // Feedback names a host: the address's host, the cookie's recipient, or (a link parameter) the site it was undone on.
        const undoHost = message.kind === "url" ? message.subject.split("/")[0]
          : message.kind === "cookie" ? ((learn.learning.fpCookies.names[message.subject] || {}).party || null)
          : (typeof message.tabUrl === "string" ? siteOfUrl(message.tabUrl) : null);
        tiersApi.undo(learn.learning.tiers, key);
        if (message.kind === "param" && decoApi) decoApi.undo(learn.learning.decorations, message.subject);
        if (message.kind === "cookie" && fpApi) fpApi.undo(learn.learning.fpCookies, message.subject);
        noteUndo(undoHost, message.tabUrl, `${message.kind} ${message.subject}`.slice(0, 120));
        saveLearner(true); await afterChange();
        return {ok: true};
      }
      case "consent-set": {
        if (typeof message.on !== "boolean") return {error: "Bad request."};
        await consent.set(message.on);
        return {ok: true};
      }
      case "learner-set": {
        if (!learnerApi || typeof message.on !== "boolean") return {error: "Bad request."};
        await learnerLoaded;
        if (message.on) delete learn.learnerState.off; else learn.learnerState.off = true;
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
    if (message && root.EGWorkerConsent.TYPES.has(message.type)) return consent.handle(message, sender);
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
    if (!learn.agg || typeof host !== "string" || !host) return;
    const site = typeof tabUrl === "string" ? siteOfUrl(tabUrl) : null;
    telemetryApi.feedback(learn.agg, {host, signal: "undo", site, detail: `learned ${kind}`.replace(/[^\x20-\x7e]/g, "?")});
    saveAggSoon();
  }
  async function learnerSummary() {
    if (!learnerApi) return null;
    const state = (await learnerLoaded) || learnerApi.createState();
    const counts = tiersApi && learn.learning ? tiersApi.counts(learn.learning.tiers) : {shadow: 0, active: 0, demoted: 0, undone: 0};
    return {on: !state.off, counts,
      learned: learnerApi.learned(state).map(({party, action, sites, why}) => ({party, action, sites: sites.length, why, ...decisionState("party", party)})),
      decorations: decoApi && learn.learning ? decoApi.learned(learn.learning.decorations).map(({name, sites, why}) => ({name, sites: sites.length, why, ...decisionState("param", name)})) : [],
      cookies: fpApi && learn.learning ? fpApi.learned(learn.learning.fpCookies).map(({name, party, sites}) => ({name, party, sites: sites.length, ...decisionState("cookie", name)})) : [],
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
    state: () => JSON.parse(JSON.stringify({tiers: learn.learning && learn.learning.tiers, decorations: learn.learning && learn.learning.decorations, fpCookies: learn.learning && learn.learning.fpCookies})),
    age: (days) => learnerLoaded.then(() => { if (tiersApi && learn.learning) tiersApi.age(learn.learning.tiers, days * 86400000); return true; })});
  root.__EGBackground = Object.freeze({store, ready, handle, sync, onMatched, tabLog: (tabId) => blocked.log(tabId), learning: learningHooks, continues, reloadIfRebuilt, onCookie, copyClean, cleanLink, counts, get sources() { return pol.sources; }, get pauses() { return {...pauses}; }, get policy() { return {...policy}; }, get grants() { return pol.grants.map(clone); }});
})(globalThis);
