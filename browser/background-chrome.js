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
  const siteReset = root.EGWorkerSiteReset ? root.EGWorkerSiteReset.create({chrome: C, hosts, ownUrl: OWN}) : null;
  const EXCEPTION_MINUTES_MAX = rulesApi.MAX_EXCEPTION_MINUTES;
  // Optional profile controls have their own saved-intent/readback controller.
  // They must remain recoverable when the unrelated DNR queue is stalled.
  const browserPrivacy = root.EGBrowserPrivacy ? root.EGBrowserPrivacy.createController(C) : null;
  if (browserPrivacy) browserPrivacy.ready.catch(() => {});
  const hardeningApi = root.EGPrivacyHardening || null;

  // ---- learning layer (worker/learning.js; docs/learning-system.md) ----
  // Created here, before anything else registers a listener, exactly where its listeners were registered inline.
  const matches = root.EGWorkerMatchLog.create({chrome: C, onMatched: (info) => onMatched(info)});
  const learn = root.EGWorkerLearning.create({chrome: C, hosts, sync: () => sync(), blockedList: matches.listFor, cleanCookie: async (cookie) => {
    await ready;
    if (modeFor(hosts.siteOf(cookie.domain.replace(/^\./, ""))) !== "relaxed") await onCookie({removed: false, cookie});
  }});
  const {learnerApi, tiersApi, telemetryApi, decoApi, fpApi, LEARN_ALARM, EMAIL_DIRECT,
    tabTop, partyCookie, matchedCategory, urlIndex, fpMemory, learnerLoaded, saveLearner, saveAggSoon, learningOn, countWeek, weekTotals,
    siteOfHost, siteOfUrl, fired, recentBlocks, breakageSignal, flushTelemetry, learningTick, decisionState, suspectOf, expectReload} = learn;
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
  // Off for a site: nothing that can break a page runs on that registrable domain (lists, your own block rules,
  // element hiding, script defences and stand-ins, link and cookie cleaning, header rules); malware and phishing
  // blocking stays. It lasts PAUSE_MINUTES (the old Pause) or until turned back on (FOREVER). It is an overlay on the saved settings, never a change to them, so when it ends (alarm, Resume,
  // or a worker or browser restart after the expiry) the site's own level and settings simply apply again. The threat
  // list and the warning page are untouched. Only the popup can start or end it; a timed pause cannot be extended
  // (it can be made permanent). A timed pause is refused under Isolation; turning a site off is not. Stored in storage.local as {site: expiresAt}.
  const PAUSE_KEY = "egressGuardPauses";
  const PAUSE_MINUTES = 15, MAX_PAUSES = 200, FOREVER = Number.MAX_SAFE_INTEGER;
  let pauses = {}, savedPauses = {};
  /** Load stored pauses, dropping anything malformed or expired. Returns the sites whose pause ended while asleep. */
  async function loadPauses() {
    const stored = (await C.storage.local.get(PAUSE_KEY))[PAUSE_KEY];
    const now = Date.now();
    const ended = [];
    pauses = {};
    const entries = stored && stored.schema === 2 && stored.scope === "top-level-psl-v2" && stored.items && typeof stored.items === "object" ? stored.items : {};
    for (const [site, until] of Object.entries(entries).slice(0, MAX_PAUSES)) {
      if (hosts.siteOf(site) !== site || !hosts.canScopeSite(site) || !Number.isFinite(until) || (until !== FOREVER && until > now + PAUSE_MINUTES * 60000)) continue;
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
  const requestedPausedUntil = (site) => (site && pauses[site] > Date.now() && (pauses[site] === FOREVER || modes.sites[site] !== "isolated") ? pauses[site] : null);
  // Applied pauses stay visible until the actual allow is removed, even if its
  // scheduled deadline passed while Chrome slept or rejected a rule update.
  const pausedUntil = (site) => (site && pol.applied && (pol.applied.pauses[site] === FOREVER || pol.applied.effectiveModes.sites[site] !== "isolated") && pol.applied.pauses[site]) || null;
  /** End pauses whose time has come; returns their sites. */
  async function endPauses(now = Date.now()) {
    const ended = Object.keys(pauses).filter((site) => pauses[site] <= now);
    for (const site of ended) delete pauses[site];
    if (ended.length) await savePauses();
    return ended;
  }
  /** The saved modes with every off or paused site laid over them: Relaxed, cleaning off, and named in `off`. */
  function effectiveModes() {
    const live = Object.keys(pauses).filter((site) => requestedPausedUntil(site));
    if (!live.length) return modes;
    return {...modes, sites: {...modes.sites, ...Object.fromEntries(live.map((site) => [site, "relaxed"]))},
      cleanOff: [...new Set([...modes.cleanOff, ...live])].sort(), off: live.sort()};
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
    const origins = new Set(["https:", "http:"].flatMap((scheme) => [`${scheme}//${site}`, `${scheme}//www.${site}`]));
    const tabs = await C.tabs.query({url: ["http://*/*", "https://*/*"]}).catch(() => []);
    for (const t of tabs) {
      let u;
      try { u = new URL(t.url); } catch { continue; }
      if (hosts.siteOf(u.hostname) === site) origins.add(u.origin);
    }
    const list = [...origins].sort();
    // Optional permission, asked for by the click in the popup (worker/messages.js).
    if (!C.browsingData || !C.browsingData.remove) return {ok: false, origins: []};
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
    countWeek(kind, n);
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
    const site = hosts.siteOf(c.domain.replace(/^\./, "")), regular = c.storeId !== "1";   // "1" is Chrome's private-window jar: cleaned, never learned from
    if (action === "remove" && regular && learn.collector && site && [...tabTop.values()].includes(site)) {
      if (!learn.learning) await learnerLoaded;
      learn.collector.noteKnownCookie(c, site);
    }
    if (!action && fpApi && site && !c.partitionKey) {
      // CookieGraph-lite: index a script-readable first-party cookie; delete a learned tracking cookie once it acts.
      if (!learn.learning) await learnerLoaded;
      // Only cookies of sites open in a tab are first party anywhere; third-party cookie churn must not evict them.
      if (regular && learningOn() && [...tabTop.values()].includes(site)) fpApi.noteCookie(fpMemory, {site, name: c.name, value: c.value, domain: c.domain, httpOnly: c.httpOnly});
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

  // ---- breakage as a guardrail (worker/easing.js): curated rules that keep breaking a site are eased there ----
  const easing = root.EGWorkerEasing.create({chrome: C, hosts, isThreat: (host) => isThreat(host), siteOfTab: (tabId) => tabTop.get(tabId) || null, isPrivate: learn.isPrivate,
    suspectOf: (tabId, site) => suspectOf(tabId, site), sync: () => sync()});

  // ---- reconciled browser policy (worker/policy.js) ----
  // Created here, where its section stood: it starts the first reconciliation (`ready`) once this script has been evaluated.
  const pol = root.EGWorkerPolicy.create({chrome: C, hosts, dnr, lists: LISTS, ownUrl: OWN, hardeningApi, store, learn,
    shared: {get modes() { return modes; }, set modes(value) { modes = value; }, get pauses() { return pauses; }, set pauses(value) { pauses = value; }},
    ALARM, CONTINUE_MINUTES, CONTINUE_BASE, EMBED_BASE, PASS_BASE, PASS_MS,
    loadGenericOff, loadModes, saveModes, loadPauses, savePauses, effectiveModes, crossesIsolation, retireNoise, isThreat,
    broadcastSite: (site) => msg.broadcastSite(site), easing});
  const {RECOVERY_ALARM, EMBED_MS, policy, knownTabs, prewarmContexts, clone, noteError, serial, sync, ready, apply, schedule, readTabs,
    hardeningStatus, setHardeningNow, retryHardeningNow, preparedHostScope, preparationFor, preparationForUrl, isolationFor, prewarm,
    saveEndpointRevocations, continues, changeGrantsNow, changeGrants, dropEndpointsNow, dropEndpoints, nextGrantId, addContinue, dropContinues} = pol;

  // ---- page scripts for one site (worker/scriptlets.js): YouTube's ads, wherever protection is on there -------------
  // Read from storage, not memory, so a change seen through storage.onChanged is never judged on stale modes.
  const scriptlets = root.EGWorkerScriptlets.create({chrome: C, keys: [MODES_KEY, PAUSE_KEY], standsDown: async (site) => {
    const got = await C.storage.local.get([MODES_KEY, PAUSE_KEY]);
    const mode = got[MODES_KEY] && got[MODES_KEY].sites ? got[MODES_KEY].sites[site] : null;
    const until = got[PAUSE_KEY] && got[PAUSE_KEY].items ? got[PAUSE_KEY].items[site] : null;
    return mode === "relaxed" || (Number.isFinite(until) && until > Date.now());
  }});
  ready.then(() => scriptlets.sync()).catch(() => {});
  // The full-page-box rule is on pages only while its setting is on (worker/uninvited.js).
  root.EGWorkerUninvited.create({chrome: C}).sync();

  // ---- is a host on the bundled malware and phishing list? ---------------------------------
  // Unpacked builds ask Chrome itself (testMatchOutcome). Packed builds lack that API, so the worker reads its own
  // packaged threat ruleset once (the CSP allows connect-src 'self' and nothing else).
  let threatNames = null;
  async function isThreat(host) {
    const D = C.declarativeNetRequest;
    if (D.testMatchOutcome) {
      try {
        const outcome = await D.testMatchOutcome({url: `https://${host}/`, type: "main_frame"});
        return outcome.matchedRules.some((m) => listKind(m.rulesetId) === "threats" ||
          (m.rulesetId === root.EGProtectionState.RULESET && m.ruleId < root.EGProtectionState.TELEMETRY_RULE_ID));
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

  // ---- per-tab blocked log (worker/blocked-log.js; matches come from worker/match-log.js) ----
  const blocked = root.EGWorkerBlockedLog.create({chrome: C, hosts, dnr, ownUrl: OWN, visible: matches.available});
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
    if (rule.rulesetId === root.EGProtectionState.RULESET) return {list: rule.ruleId >= root.EGProtectionState.TELEMETRY_RULE_ID ? "trackers" : "threats"};
    const list = dnr.categoryOf(rule.rulesetId);
    return list ? {list} : null;
  }

  /** One rule that acted on a request. Returns the name of the list that blocked it, or null. */
  async function onMatched(info) {
    const {request, rule, gone} = info;
    if (!request || request.tabId === undefined || request.tabId < 0) return null;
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
    if (!source) return null;
    if (!gone) easing.observe(request, source);
    countWeek("blocked");
    if (source.list === "threats") countWeek("threats");
    if (!gone) await blocked.record(request, source);
    return source.list;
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
  const protection = root.EGProtectionState.create(C);
  protection.ready.catch(() => {});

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

  // The toolbar says "off" on a tab whose site is off or paused. A tab's own badge text outranks the blocked count.
  const marked = new Set();
  async function markTab(tabId, url) {
    if (!C.action || !C.action.setBadgeText) return;
    const off = Boolean(pausedUntil(hosts.siteOf(hosts.hostOfUrl(url) || "")));
    if (!off && !marked.has(tabId)) return;
    if (off) marked.add(tabId); else marked.delete(tabId);
    try { await C.action.setBadgeText({tabId, text: off ? "off" : null}); } catch { /* the tab closed */ }
  }
  async function markSite(site) {
    for (const tab of await C.tabs.query({url: ["http://*/*", "https://*/*"]}).catch(() => [])) {
      if (!site || hosts.siteOf(hosts.hostOfUrl(tab.url) || "") === site) await markTab(tab.id, tab.url);
    }
  }
  ready.then(() => markSite()).catch(() => {});

  C.tabs.onUpdated.addListener((tabId, info, tab) => {
    if (tab && tab.url && (info.status || info.url)) ready.then(() => markTab(tabId, tab.url)).catch(() => {});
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
    if (alarm.name === LEARN_ALARM) { await ready; await learningTick().catch(() => {}); await easing.tick().catch(() => {}); return; }
    if (alarm.name !== ALARM && alarm.name !== RECOVERY_ALARM) return;
    await ready;
    const before = pol.applied ? Object.keys(pol.applied.pauses) : [];
    await sync().catch(() => {});
    if (before.length) await scriptlets.sync();
    if (policy.state === "applied") {
      for (const site of before) if (!pausedUntil(site)) { await broadcastSite(site); await markSite(site); }
      await broadcast();
    }
  });

  // ---- refused by the proxy ------------------------------------------------------
  // Native messaging reads the system guard’s private decision socket. No web origin exposes this lookup.
  /** A top-level load the proxy refused: replace Chrome's bare error with refused.html, naming the layer and list. */
  async function explainRefusal(details) {
    if (details.frameId !== 0 || details.error !== "net::ERR_TUNNEL_CONNECTION_FAILED") return;
    if (!/^https?:/.test(details.url || "")) return;
    const host = hosts.hostOfUrl(details.url);
    if (!host) return;
    const why = await root.EGProtectionState.refusalReason(C, host);
    if (!why) return;
    // The tab may have moved on while we asked; only replace the failed load itself.
    const tab = await C.tabs.get(details.tabId).catch(() => null);
    if (tab && tab.url && tab.url !== details.url && tab.pendingUrl !== details.url) return;
    const query = new URLSearchParams({layer: why.layer === "dns-filter" ? "dns-filter" : "proxy",
      source: typeof why.source === "string" ? why.source : "", allow: why.can_allow === true ? "1" : "0"});
    // Where this guard keeps permanent allows (it differs between installs); shown as text on the page.
    if (typeof why.allow_file === "string" && why.allow_file.length <= 200) query.set("file", why.allow_file);
    await C.tabs.update(details.tabId, {url: `${OWN}refused.html?${query}#${details.url}`});
  }

  // ---- messaging (worker/messages.js) ----
  // Created last, where the onMessage listener was registered inline: it registers that listener.
  const msg = root.EGWorkerMessages.create({chrome: C, shared: {get modes() { return modes; }, set modes(value) { modes = value; },
    get pauses() { return pauses; }, set pauses(value) { pauses = value; }, get genericOff() { return genericOff; }, set genericOff(value) { genericOff = value; }},
    OWN, dnr, LISTS, hosts, pausedUntil, store, cleaningOn, pol, policy, listKind, ready, apply, knownTabs, importedCosmetic, modeFor,
    crossesIsolation, ISOLATION_REPAIR_ERROR, loadEmbed, isThreat, blocked, addScannerPass, schedule, learn, learningOn, siteOfUrl, telemetryApi,
    saveAggSoon, PASS_BASE, bump, CONTINUE_MINUTES, addContinue, consent, learnerApi, learnerLoaded, readTabs, preparedHostScope, preparationForUrl,
    preparationFor, weekTotals, rulesApi, isolationFor, savedModeFor, countsReady, counts, MAX_MODE_SITES, saveModes, copyClean, isolationSelected,
    requestedPausedUntil, endPauses, MAX_PAUSES, PAUSE_MINUTES, FOREVER, markSite, savePauses, clearWorkers, MAX_ALLOWED_HOSTS, tiersApi, saveLearner, decoApi, fpApi,
    MAX_GENERIC_OFF, GENERIC_KEY, EXCEPTION_MINUTES_MAX, dropEndpointsNow, serial, hardeningStatus, setHardeningNow, retryHardeningNow,
    browserPrivacy, recentBlocks, breakageSignal, decisionState, urlIndex, suspectOf, expectReload, easing, siteReset});
  const {handle, broadcast, broadcastSite} = msg;
  // learning: for the real-Chrome check, which runs a tick at a chosen time (a week on) and sends telemetry at once.
  const learningHooks = Object.freeze({tick: (now) => learningTick(now), flush: () => flushTelemetry(), loaded: () => learnerLoaded.then(() => true),
    state: () => JSON.parse(JSON.stringify({tiers: learn.learning && learn.learning.tiers, decorations: learn.learning && learn.learning.decorations, fpCookies: learn.learning && learn.learning.fpCookies, collectors: learn.learning && learn.learning.collectors})),
    age: (days) => learnerLoaded.then(() => { if (tiersApi && learn.learning) tiersApi.age(learn.learning.tiers, days * 86400000); return true; })});
  root.__EGBackground = Object.freeze({store, ready, handle, sync, protection, onMatched, tabLog: (tabId) => blocked.log(tabId), learning: learningHooks, continues, reloadIfRebuilt, onCookie, copyClean, cleanLink, counts, get sources() { return pol.sources; }, get pauses() { return {...pauses}; }, get policy() { return {...policy}; }, get grants() { return pol.grants.map(clone); }});
})(globalThis);
