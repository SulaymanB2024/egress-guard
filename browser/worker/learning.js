/* The learning layer (docs/learning-system.md): what the worker watches Chrome send, what it learns from that, and the
 * counts it keeps (this week's results, the daily aggregates posted to the local guard). It owns the learned state and
 * its storage, the learner/tier/decoration/cookie observers and their listeners, and the telemetry flush. Its
 * listeners are registered inside create(), so the worker calls create() synchronously at top level. Compiling the
 * learned decisions into rules stays with the browser policy, which reads this state through the returned getters. */
(function (root) {
  "use strict";

  /** @param {object} deps chrome; hosts (core/hosts.js); sync(), recompiles the browser policy (only called later, never during create);
   *   blockedList(d) -> Promise<list|null>, the list that blocked the request in an onErrorOccurred event (worker/match-log.js). */
  function create({chrome: C, hosts, sync, cleanCookie = null, blockedList = null}) {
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
    const collectorApi = root.EGCollectorLearning || null;
    const LEARNED_URLS = root.EGLearnedUrls && Array.isArray(root.EGLearnedUrls.entries) ? root.EGLearnedUrls : {entries: [], rulesets: {}};
    const LEARNER_KEY = "egressGuardLearner", LEARNING_KEY = "egressGuardLearning", AGG_KEY = "learnAggregate";
    const LEARNED_BASE = 800000;      // dynamic rule ids: learned parties
    const DECORATION_BASE = 810000;   // learned link decorations
    const URL_OVERRIDE_BASE = 820000; // classifier addresses lifted on some sites (their static rule is switched off)
    const COLLECTOR_BASE = 830000;    // scoped reporting endpoints
    const COOKIE_TTL = 5 * 60000, JAR_TTL = 10 * 60000, MAX_MEMO = 4000;
    const LEARN_ALARM = "eg-learn", LEARN_MINUTES = 5;
    const EMAIL_DIRECT = new Set(["ses", "substack", "mandrill"]);   // email click trackers that carry the destination
    // Optional local pipe, registered for this extension ID. Never use HTTP as a fallback: any system proxy can claim
    // to be Flypaper. Without this integration, learning remains inside the browser.
    const LEARNING_HOST = "org.egress_guard.learning";
    const BLOCK_WINDOW = 10 * 60000, RELOAD_WINDOW = 5000, MAX_SITE_BLOCKS = 32, MAX_BLOCK_SITES = 300;
    const tabTop = new Map();         // tabId -> registrable domain of the top-level page
    const siteMemo = new Map();       // host -> registrable domain (PSL lookups are the hot path's main cost)
    const partyCookie = new Map();    // party -> {at, value: boolean | Promise<boolean>}
    const jarSeen = new Map();        // site -> when its first-party cookies were last indexed
    const pages = new Map();          // tabId -> {site, decorations: Map(hash -> name), fired: Set(keys), blocks: [{host, at}], prev}
    const suspects = new Map();       // tabId -> {site, hosts, at}: reloaded within RELOAD_WINDOW of a block, so it may have broken
    const selfReloads = new Set();    // tabs the worker reloads itself (Pause and reload): not a breakage signal of their own
    const navFired = new Map();       // tabId -> decision keys a navigation's address fired (before Chrome rewrote it)
    const matchedCategory = new Map();// requestId -> list that blocked it (worker/match-log.js, unpacked builds)
    const urlIndex = new Map(LEARNED_URLS.entries.filter((e) => e && typeof e.host === "string" && typeof e.path === "string")
      .map((e) => [e.host + e.path, {id: e.id, key: `url:${e.host}${e.path}`, max: e.max === "T2" ? "T2" : "T1"}]));
    const fpMemory = fpApi ? fpApi.createMemory() : null;
    let learnerState = null, learnerTimer = null;
    let learning = null, learningTimer = null;   // {tiers, decorations, fpCookies}
    let agg = telemetryApi ? telemetryApi.create() : null, siteBlocks = {}, aggTimer = null;
    let settingsReadable = true;
    // Private windows: blocked like any other, never learned from. Chrome puts no incognito mark on a request, so keep
    // the private tabs' ids; learnerLoaded waits for the first list, because a restarted worker has forgotten them.
    const privateTabs = new Set(), notePrivate = (tab) => { if (tab?.incognito) privateTabs.add(tab.id); };
    C.tabs?.onCreated?.addListener(notePrivate);
    const tabsKnown = C.tabs?.query ? C.tabs.query({}).then((tabs) => tabs.forEach(notePrivate), () => {}) : Promise.resolve();
    const learnerLoaded = !learnerApi ? Promise.resolve(null) : Promise.all([C.storage.local.get([LEARNER_KEY, LEARNING_KEY]), tabsKnown]).then(([stored]) => {
      learnerState = learnerApi.validState(stored[LEARNER_KEY]);
      // Preserve a known opt-out even if unrelated parts of the old schema are malformed.
      if (stored[LEARNER_KEY]?.off) learnerState.off = true;
      // The Chrome Web Store copy keeps no browsing history until the person turns learning on.
      if (root.EGLists?.store && !stored[LEARNER_KEY]) learnerState.off = true;
      learnerApi.prune(learnerState);
      const saved = stored[LEARNING_KEY] || {};
      learning = {tiers: tiersApi ? tiersApi.validState(saved.tiers) : null, decorations: decoApi ? decoApi.validState(saved.decorations) : null,
        fpCookies: fpApi ? fpApi.validState(saved.fpCookies) : null, collectors: collectorApi ? collectorApi.validState(saved.collectors) : null};
      if (tiersApi) {
        tiersApi.prune(learning.tiers);
        // A party that can no longer be learned (added to NEVER_LEARN after it was, or now one of the user's own sites) stops
        // watching and acting at once.
        for (const [key, d] of Object.entries(learning.tiers.decisions)) {
          if (d.kind === "party" && (!learnerApi.learnable(d.subject) || learnerApi.ownSite(learnerState, d.subject))) delete learning.tiers.decisions[key];
          if (collectorApi?.KINDS.includes(d.kind) && !collectorApi.lookup(learning.collectors, d.subject)) delete learning.tiers.decisions[key];
        }
        // Parties learned before tiers existed start in shadow; their clock started when they were learned.
        for (const {party, action, learnedAt} of learnerApi.learned(learnerState)) {
          const key = tiersApi.keyOf("party", party);
          if (!tiersApi.get(learning.tiers, key)) tiersApi.propose(learning.tiers, {kind: "party", subject: party, max: action === "block" ? "T2" : "T1", now: learnedAt});
        }
        for (const [subject, entry] of urlIndex) if (!tiersApi.get(learning.tiers, entry.key)) tiersApi.propose(learning.tiers, {kind: "url", subject, max: entry.max});
      }
      if (decoApi) decoApi.prune(learning.decorations);
      if (fpApi) fpApi.prune(learning.fpCookies);
      if (collectorApi) collectorApi.prune(learning.collectors);
      return learnerState;
    }, () => {
      // A read error cannot establish consent. Do not persist fallback defaults.
      settingsReadable = false;
      learnerState = learnerApi.createState();
      learnerState.off = true;
      learning = {tiers: tiersApi ? tiersApi.createState() : null, decorations: decoApi ? decoApi.createState() : null, fpCookies: fpApi ? fpApi.createState() : null,
        collectors: collectorApi ? collectorApi.createState() : null};
      return learnerState;
    });
    let generation = 0;
    const AGG_SCHEMA = 3; // No raw path segments or free-form feedback. Never re-export an older session.
    const learningOn = () => Boolean(learnerState && !learnerState.off);
    const aggLoaded = !telemetryApi ? Promise.resolve() : Promise.all([C.storage.session.get(AGG_KEY), learnerLoaded]).then(([stored]) => {
      const saved = stored[AGG_KEY];
      if (!saved || saved.schema !== AGG_SCHEMA || generation || (learnerApi && !learningOn())) return;
      if (saved.agg && saved.agg.day === agg.day) {
        for (const r of (saved.agg.rows || []).slice(0, 6000)) {
          if (!r || !r.day || !r.site || !r.party || agg.rows.size >= 6000) continue;
          const key = telemetryApi.rowKey(r.day, r.site, r.party);
          if (!agg.rows.has(key)) agg.rows.set(key, r);
        }
        agg.feedback.push(...(saved.agg.feedback || []).slice(0, 500 - agg.feedback.length));
      }
      if (saved.siteBlocks && typeof saved.siteBlocks === "object") siteBlocks = {...saved.siteBlocks, ...siteBlocks};
    }).catch(() => {});
    function saveLearner(now) {
      if (!settingsReadable || (learnerTimer && !now)) return;
      clearTimeout(learnerTimer);
      learnerTimer = setTimeout(() => { learnerTimer = null; C.storage.local.set({[LEARNER_KEY]: learnerState, [LEARNING_KEY]: learning}).catch(() => {}); }, now ? 0 : 15000);
    }
    // The aggregate outlives a stopped worker in session storage (memory only; never written to disk).
    async function saveAgg() {
      clearTimeout(aggTimer); aggTimer = null;
      if (!agg) return;
      await C.storage.session.set({[AGG_KEY]: {schema: AGG_SCHEMA,
        agg: {day: agg.day, rows: [...agg.rows.values()], feedback: agg.feedback}, siteBlocks: learningOn() ? siteBlocks : {}}});
    }
    function saveAggSoon() {
      if (!agg || aggTimer || (learnerApi && !learningOn())) return;
      aggTimer = setTimeout(() => saveAgg().catch(() => {}), 10000);
    }
    // Invalidate pending work synchronously. Re-enabling must never authorize a
    // receiver discovery or cookie read that started under the previous choice.
    function discardPending() {
      generation++;
      collector?.discardPending?.();
      if (agg) agg = telemetryApi.create();
      siteBlocks = {};
      partyCookie.clear(); jarSeen.clear(); fpMemory?.clear(); navFired.clear();
      for (const page of pages.values()) {
        page.decorations.clear(); page.fired.clear(); page.blocks.length = 0; page.prev = null;
      }
    }
    async function setEnabled(on) {
      await learnerLoaded;
      if (!learnerState || !settingsReadable || typeof on !== "boolean") return false;
      if (on && learningOn()) return true;
      clearTimeout(learnerTimer); learnerTimer = null;
      learnerState.off = true;
      discardPending();
      if (!on) {
        // Persist the opt-out even if session cleanup fails. Never acknowledge
        // success before both writes finish. The live worker remains off.
        const [choice, clear] = await Promise.allSettled([
          C.storage.local.set({[LEARNER_KEY]: learnerState, [LEARNING_KEY]: learning}), saveAgg()]);
        if (choice.status === "rejected") saveLearner(true);
        return choice.status === "fulfilled" && clear.status === "fulfilled";
      }
      try {
        // Clear any previous session before making a new opt-in durable.
        await saveAgg();
        const next = {...learnerState};
        delete next.off;
        await C.storage.local.set({[LEARNER_KEY]: next, [LEARNING_KEY]: learning});
        delete learnerState.off;
        return true;
      } catch { return false; }
    }
    C.permissions?.onRemoved?.addListener((change) => {
      if (!change.permissions?.includes("nativeMessaging")) return;
      discardPending();
      saveAgg().catch(() => {});
    });
    // This week's results for the popup (core/weekly.js): counts per local day, no sites, kept in this profile only.
    // A cookie prompt or an email link is rare and written at once. Blocks, cleaned links and removed cookies arrive
    // dozens per page, so they are written together 300 ms after the first, well inside the 30 s Chrome keeps a worker
    // alive after the event that caused it.
    const weeklyApi = root.EGWeekly || null, WEEK_KEY = "egressGuardWeek", BATCHED = new Set(["blocked", "threats", "links", "cookies"]);
    let week = weeklyApi ? weeklyApi.create() : null, weekTimer = null;
    const weekLoaded = !weeklyApi ? Promise.resolve() : C.storage.local.get(WEEK_KEY).then((stored) => { week = weeklyApi.clean(stored[WEEK_KEY]); }, () => {});
    const saveWeek = () => { clearTimeout(weekTimer); weekTimer = null; C.storage.local.set({[WEEK_KEY]: week}).catch(() => {}); };
    function countWeek(name, n = 1) {
      if (!weeklyApi) return;
      weekLoaded.then(() => {
        if (!weeklyApi.add(week, name, Date.now(), n)) return;
        if (!BATCHED.has(name)) saveWeek();
        else if (!weekTimer) weekTimer = setTimeout(saveWeek, 300);
      });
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
      if (!tiersApi || !learning || !learningOn()) return null;
      const tier = tiersApi.fire(learning.tiers, key, site, now);
      if (!tier) return null;
      const page = pages.get(tabId);
      if (page) page.fired.add(key);
      if (agg) telemetryApi.decision(agg, {site, party, kind: key.slice(0, key.indexOf(":")), tier, now});
      saveLearner(false);
      return tier;
    }
    /** Propose a newly learned decision in shadow and say so to the store's caller (the next policy pass compiles it). */
    function propose(kind, subject, max, now) {
      if (!tiersApi || !learning) return;
      tiersApi.propose(learning.tiers, {kind, subject, max, now});
      saveLearner(true);
    }
    const collector = collectorApi && root.EGWorkerCollectorLearning && root.EGWorkerCollectorLearning.create({
      chrome: C, api: collectorApi, learner: learnerApi, tiers: tiersApi, decorations: decoApi, fp: fpApi, hosts,
      getState: () => learning, getLearner: () => learnerState, ready: learnerLoaded, isEnabled: learningOn, isPrivate: (tabId) => privateTabs.has(tabId), topOf: (tabId) => tabTop.get(tabId),
      propose, fired, save: saveLearner, sync, intervention: rememberIntervention,
    });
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
      if ((!fpApi && !cleanCookie) || !C.cookies || !C.cookies.getAll || now - (jarSeen.get(site) || 0) < JAR_TTL) return;
      if (jarSeen.size >= MAX_MEMO) jarSeen.clear();
      jarSeen.set(site, now);
      const started = learningOn() ? generation : null;
      C.cookies.getAll({domain: site}).then((jar) => {
        for (const c of jar.slice(0, 200)) {
          if (c.partitionKey || siteOfHost(c.domain.replace(/^\./, "")) !== site) continue;
          // Known tracking cookies can predate the current companion session.
          // Reuse the already-scoped jar read and the existing cookie-cleaning
          // policy (including site repair). No additional per-request reads.
          if (cleanCookie && !c.httpOnly && root.EGCookies?.classify(c.name, c.domain)) {
            cleanCookie(c).catch(() => {});
          }
          if (fpApi && started === generation && learningOn()) fpApi.noteCookie(fpMemory, {site, name: c.name, value: c.value, domain: c.domain, httpOnly: c.httpOnly});
        }
      }, () => {});
    }
    function observeNavigation(d, url, site, now) {
      const prev = pages.get(d.tabId);
      const page = {site, at: now, decorations: new Map(), fired: new Set(navFired.get(d.tabId) || []), blocks: [],
        prev: prev ? {blocks: prev.blocks, fired: prev.fired, site: prev.site} : null};
      navFired.delete(d.tabId);
      pages.set(d.tabId, page);
      indexJar(site, now);
      if (!learningOn()) return;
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
      if (privateTabs.has(d.tabId)) { if (d.type === "main_frame") tabTop.set(d.tabId, party); return; }
      if (d.type === "main_frame") {
        if (collector) collector.navigation(d, url, party, now).catch(() => {});
        tabTop.set(d.tabId, party); observeNavigation(d, url, party, now); return;
      }
      let top = tabTop.get(d.tabId);
      if (!top && d.initiator) top = siteOfUrl(d.initiator);
      if (collector && top) collector.observe(d, url, top, party, now);
      if (!top || top === party) return;
      // Learned decisions that would act (shadow) or act without blocking (strip) on this request.
      if (learning?.tiers?.decisions[`party:${party}`]) fired(`party:${party}`, top, d.tabId, party, now);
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
      const started = generation;
      const cookie = partyCookieEvidence(party, now);
      if (typeof cookie === "boolean") learnRecord(top, party, d.type, cookie, ids, url, now);
      else cookie.then((found) => {
        if (started !== generation || !learningOn()) return;
        learnRecord(top, party, d.type, found, ids, url, now);
        saveAggSoon();
      });
      saveAggSoon();
    }
    /** A recent network intervention for the existing repair and demotion flow. */
    function rememberIntervention(top, tabId, host, now) {
      const page = pages.get(tabId);
      if (page && page.blocks.length < 64) page.blocks.push({host, at: now});
      let list = siteBlocks[top];
      if (!list) {
        list = siteBlocks[top] = [];
        const sites = Object.keys(siteBlocks);
        if (sites.length > MAX_BLOCK_SITES) for (const s of sites.slice(0, sites.length - MAX_BLOCK_SITES)) delete siteBlocks[s];
      }
      list.push({host, at: now});
      if (list.length > MAX_SITE_BLOCKS) list.splice(0, list.length - MAX_SITE_BLOCKS);
      saveAggSoon();
    }
    /** A request a rule blocked (Chrome reports it as net::ERR_BLOCKED_BY_CLIENT). */
    /** `seenTop`: the site the tab showed when the request was blocked; the tab may have moved on since. */
    function observeBlocked(d, seenTop) {
      if (d.error !== "net::ERR_BLOCKED_BY_CLIENT" || !Number.isInteger(d.tabId) || d.tabId < 0) return;
      if (privateTabs.has(d.tabId)) { matchedCategory.delete(d.requestId); return; }
      let url;
      try { url = new URL(d.url); } catch { return; }
      const party = siteOfHost(url.hostname);
      if (!party || d.type === "main_frame") return;
      const top = seenTop || tabTop.get(d.tabId) || (d.initiator ? siteOfUrl(d.initiator) : null);
      if (!top) return;
      const now = Date.now(), category = matchedCategory.get(d.requestId) || "unknown";
      matchedCategory.delete(d.requestId);
      rememberIntervention(top, d.tabId, url.hostname, now);
      if (collector) collector.blocked(d, url, top, party, now);
      if (top !== party) {
        if (learning?.tiers?.decisions[`party:${party}`] && (category === "learned" || category === "unknown")) fired(`party:${party}`, top, d.tabId, party, now);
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
    function breakageSignal(site, signal, {hosts: involved = [], keys = null} = {}) {
      if (!site || !learningOn()) return;
      if (agg) {
        for (const host of [...new Set(involved)].slice(0, 8)) telemetryApi.feedback(agg, {host, signal, site});
        saveAggSoon();
      }
      if (!tiersApi || !learning) return;
      const now = Date.now();
      const changes = tiersApi.breakage(learning.tiers, {site, keys, signal, now});
      if (!keys && collectorApi && (signal === "pause" || signal === "relax")) {
        // A site-wide repair may follow a native redirect while the worker was waking.
        // Each collector decision has a single publisher scope; lift remaining active
        // decisions on that publisher even if one intervention's accounting was missed.
        const scoped = Object.entries(learning.tiers.decisions).filter(([, d]) =>
          collectorApi.KINDS.includes(d.kind) && tiersApi.tierOn(d, site) !== "T0" &&
          collectorApi.lookup(learning.collectors, d.subject)?.site === site).map(([key]) => key);
        changes.push(...tiersApi.breakage(learning.tiers, {site, keys: scoped, signal, now}));
      }
      if (!changes.length) return;
      saveLearner(true);
      const acting = changes.some((c) => c.action === "demote" ? c.from !== "T0" : c.tier !== "T0");
      if (acting) sync().catch(() => {});
    }
    async function nativeMessage(message) {
      let timer;
      try {
        return await Promise.race([C.runtime.sendNativeMessage(LEARNING_HOST, message),
          new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("local-learning-timeout")), 5000); })]);
      } finally { clearTimeout(timer); }
    }
    async function localLearningAvailable() {
      try {
        if (!C.runtime || typeof C.runtime.sendNativeMessage !== "function" || !C.permissions ||
            !await C.permissions.contains({permissions: ["nativeMessaging"]})) return false;
        const reply = await nativeMessage({schema: 1, command: "capabilities"});
        return Boolean(reply && reply.schema === 1 && reply.ok === true && reply.product === "egress-guard" &&
          reply.transport === "native" && reply.learning === true);
      } catch { return false; }
    }
    let flushing = null;
    function flushTelemetry(now = Date.now()) {
      if (!flushing) flushing = performFlush(now).finally(() => { flushing = null; });
      return flushing;
    }
    /** Optional native receiver only. Unavailable or failed receivers drop a bounded batch; no network fallback. */
    async function performFlush(now) {
      if (!agg) return {sent: 0};
      await aggLoaded;
      await learnerLoaded;
      if (tiersApi && learning && learningOn()) telemetryApi.snapshot(agg, tiersApi.counts(learning.tiers), now);
      const old = agg, started = generation;
      // Seal this transaction before any I/O. A failed or slow native call
      // cannot consume observations that arrive for the next alarm.
      agg = telemetryApi.create(now);
      let sent = 0;
      const enabled = () => started === generation && (!learnerApi || learningOn());
      // Retire the saved snapshot before handing it to a separate process.
      // Dropping a batch is preferable to replaying it after a worker restart.
      try { await saveAgg(); } catch { return {sent}; }
      const local = enabled() && !telemetryApi.empty(old) && await localLearningAvailable();
      for (let i = 0; local && enabled() && i < 8; i++) {
        const body = telemetryApi.drain(old);
        if (!body) break;
        try {
          const reply = await nativeMessage({schema: 1, command: "ingest", batch: JSON.parse(body)});
          if (!reply || reply.schema !== 1 || reply.ok !== true) break;
          sent++;
        } catch { break; }
      }
      // The detached batch is discarded even on failure. Only fresh events survive.
      if (started === generation && !telemetryApi.empty(agg)) await saveAgg().catch(() => {});
      return {sent};
    }
    /** The periodic pass: promote decisions that earned it, send telemetry, keep state small. */
    async function learningTick(now = Date.now()) {
      await learnerLoaded;
      if (tiersApi && learning && learningOn()) {
        const changes = tiersApi.tick(learning.tiers, now);
        if (changes.length) {
          // Persist an earned tier before installing the native rule. Chrome keeps dynamic rules while the worker sleeps.
          clearTimeout(learnerTimer); learnerTimer = null;
          try { await C.storage.local.set({[LEARNER_KEY]: learnerState, [LEARNING_KEY]: learning}); }
          catch {
            for (const change of changes) {
              const d = tiersApi.get(learning.tiers, change.key);
              if (d && d.tier === change.to) d.tier = change.from;
            }
            saveLearner(false);
            return flushTelemetry(now);
          }
          await sync().catch(() => {});
        }
      }
      return flushTelemetry(now);
    }
    if (learnerApi && C.webRequest && C.webRequest.onSendHeaders) {
      C.webRequest.onSendHeaders.addListener((d) => { if (learnerState) observeRequest(d); else learnerLoaded.then(() => observeRequest(d)).catch(() => {}); },
        {urls: ["http://*/*", "https://*/*"]});
      if (C.webRequest.onErrorOccurred) C.webRequest.onErrorOccurred.addListener((d) => {
        // The list that blocked it is looked up after the fact (worker/match-log.js), so wait for its name.
        const seenTop = tabTop.get(d.tabId);
        Promise.all([learnerLoaded, blockedList ? blockedList(d) : null]).then(([, list]) => {
          if (list) matchedCategory.set(d.requestId, list);
          observeBlocked(d, seenTop);
        }).catch(() => {});
      }, {urls: ["http://*/*", "https://*/*"]});
      if (C.tabs && C.tabs.onRemoved) C.tabs.onRemoved.addListener((tabId) => {
        privateTabs.delete(tabId); tabTop.delete(tabId); pages.delete(tabId); navFired.delete(tabId); suspects.delete(tabId); selfReloads.delete(tabId);
      });
    }
    if (C.webNavigation && (decoApi || tiersApi)) {
      // The address a navigation started with, before Chrome's rules rewrote it: which learned decorations it carries.
      if (C.webNavigation.onBeforeNavigate) C.webNavigation.onBeforeNavigate.addListener((d) => {
        if (d.frameId !== 0 || !learning || !Number.isInteger(d.tabId) || d.tabId < 0 || privateTabs.has(d.tabId)) return;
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
      // A reload within RELOAD_WINDOW of a block on the page it reloads: the page probably broke. The popup says so on
      // that tab until it goes somewhere else; a reload the worker started itself says nothing.
      if (C.webNavigation.onCommitted) C.webNavigation.onCommitted.addListener((d) => {
        if (d.frameId !== 0) return;
        if (learnerApi && d.documentLifecycle !== "prerender") learnerLoaded.then(() => { if (!privateTabs.has(d.tabId)) return visited(d.url, Date.now()); }).catch(() => {});
        suspects.delete(d.tabId);
        if (d.transitionType !== "reload") return;
        const page = pages.get(d.tabId), prev = page && page.prev;
        if (selfReloads.delete(d.tabId)) { if (page) page.prev = null; return; }
        if (!prev || !prev.site) return;
        const now = Date.now(), recent = prev.blocks.filter((b) => now - b.at <= RELOAD_WINDOW);
        page.prev = null;
        if (!recent.length) return;
        suspects.set(d.tabId, {site: prev.site, hosts: [...new Set(recent.map((b) => b.host))].slice(0, 8), at: now});
        learnerLoaded.then(() => breakageSignal(prev.site, "reload_after_block", {hosts: recent.map((b) => b.host), keys: prev.fired.size ? [...prev.fired] : null})).catch(() => {});
      }, {url: [{schemes: ["http", "https"]}]});
    }
    if (C.alarms) {
      C.alarms.get(LEARN_ALARM).then((existing) => {
        if (!existing) C.alarms.create(LEARN_ALARM, {delayInMinutes: LEARN_MINUTES, periodInMinutes: LEARN_MINUTES});
      }).catch(() => {});
    }
    /**
     * The user opened a page of `url`'s site (a committed top-level navigation, not a prerender). On the second day of
     * such visits the site counts as the user's own (core/learner.js ownSite): its learned decision is dropped, and the
     * policy recompiled if that decision was acting.
     */
    function visited(url, now) {
      if (!learningOn()) return;
      let site;
      try { site = siteOfHost(new URL(url).hostname); } catch { return; }
      if (!site || !learnerApi.visit(learnerState, site, now)) { if (site) saveLearner(); return; }
      const key = tiersApi ? tiersApi.keyOf("party", site) : null, d = key && learning && learning.tiers.decisions[key];
      if (d) delete learning.tiers.decisions[key];
      saveLearner(true);
      const scoped = collectorApi && learning.collectors && collectorApi.KINDS.some((kind) =>
        tiersApi.enforced(learning.tiers, kind).some(({subject}) => {
          const match = collectorApi.lookup(learning.collectors, subject);
          return match && !match.entry.route.first && siteOfUrl(match.entry.route.origin) === site;
        }));
      if (scoped || d && !d.undone && !d.demoted && d.tier !== "T0") sync().catch(() => {});
    }
    /** What the popup says when this tab's page may have broken: the hosts blocked just before the reload, on `site`. */
    function suspectOf(tabId, site) {
      const s = suspects.get(tabId);
      return s && s.site === site ? {hosts: [...s.hosts], at: s.at} : null;
    }
    /** The next reload of `tabId` comes from the worker (Pause and reload), not from a page that broke again. */
    function expectReload(tabId) { if (Number.isInteger(tabId) && tabId >= 0) { selfReloads.add(tabId); suspects.delete(tabId); } }
    /** Learned decisions for the popup, in plain states: watching (shadow), acting, stopped (demoted or undone). */
    function decisionState(kind, subject) {
      const d = tiersApi && learning ? tiersApi.get(learning.tiers, tiersApi.keyOf(kind, subject)) : null;
      if (!d) return {state: "watching", tier: "T0", off: 0};
      return {state: d.undone ? "allowed" : d.demoted ? "stopped" : d.tier === "T0" ? "watching" : "acting", tier: d.tier, off: d.off.length};
    }


    return {
      learnerApi, tiersApi, telemetryApi, decoApi, fpApi, collectorApi, collector, LEARNED_URLS, LEARNED_BASE, DECORATION_BASE, URL_OVERRIDE_BASE, COLLECTOR_BASE, LEARN_ALARM, EMAIL_DIRECT,
      tabTop, isPrivate: (tabId) => privateTabs.has(tabId), partyCookie, matchedCategory, urlIndex, fpMemory, learnerLoaded, saveLearner, saveAggSoon, learningOn, setEnabled, countWeek, weekTotals,
      siteOfHost, siteOfUrl, fired, recentBlocks, breakageSignal, flushTelemetry, learningTick, decisionState, suspectOf, expectReload,
      // State that is reassigned (on load, on a new day): read it through these, never keep a copy.
      get learnerState() { return learnerState; },
      get learning() { return learning; },
      get agg() { return agg; },
    };
  }

  root.EGWorkerLearning = Object.freeze({create});
})(globalThis);
