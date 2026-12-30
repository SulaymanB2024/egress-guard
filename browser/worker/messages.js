/* Messaging: the popup, warning page, unwrap page, welcome page and content scripts talk to the worker here. It owns the
 * sender checks, the reply for every message type, the broadcasts that tell open pages about a change, and the one
 * runtime.onMessage listener. create() registers that listener, so the worker calls it synchronously at top level, last,
 * where the inline listener used to be registered. The saved modes, pauses and ad-slot setting stay with the worker and
 * are read and replaced through `shared`. */
(function (root) {
  "use strict";

  /**
   * @param {object} deps chrome and the core modules; the worker's state and helpers (modes, pauses, the policy API `pol`, the learning API `learn`,
   *   consent, counts, the blocked log...) and `shared`, accessors for the worker's `modes`, `pauses` and `genericOff`.
   */
  function create({chrome: C, shared,
    OWN, dnr, LISTS, hosts, pausedUntil, store, cleaningOn, pol, policy, listKind, ready, apply, knownTabs, importedCosmetic, modeFor,
    crossesIsolation, ISOLATION_REPAIR_ERROR, loadEmbed, isThreat, blocked, addScannerPass, schedule, learn, learningOn, siteOfUrl, telemetryApi,
    saveAggSoon, PASS_BASE, bump, CONTINUE_MINUTES, addContinue, consent, learnerApi, learnerLoaded, readTabs, preparedHostScope, preparationForUrl,
    preparationFor, weekTotals, rulesApi, isolationFor, savedModeFor, countsReady, counts, MAX_MODE_SITES, saveModes, copyClean, isolationSelected,
    requestedPausedUntil, endPauses, MAX_PAUSES, PAUSE_MINUTES, FOREVER, markSite, savePauses, clearWorkers, MAX_ALLOWED_HOSTS, tiersApi, saveLearner, decoApi, fpApi,
    MAX_GENERIC_OFF, GENERIC_KEY, EXCEPTION_MINUTES_MAX, dropEndpointsNow, serial, hardeningStatus, setHardeningNow, retryHardeningNow,
    browserPrivacy, recentBlocks, breakageSignal, decisionState, urlIndex, suspectOf, expectReload, easing = null, siteReset = null}) {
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

    // Site repair is a local content-script hint. It never changes request
    // rules, coaching signals, consent, fingerprinting, cookies or site modes.
    // Only canonical origins go into session storage. No URLs, paths or query
    // values. Load once per worker, never one storage call per click or frame.
    const REPAIR = "tabCompatibilityV1", REPAIR_MS = 10 * 60000, MAX_REPAIRS = 24;
    const repairs = new Map();
    let repairReady = false, repairStorage = false;
    function scopedAddress(value) {
      try {
        const u = new URL(value);
        if (u.protocol !== "https:" || u.username || u.password || !u.hostname || u.hostname.endsWith(".")) return null;
        const host = hosts.hostOfUrl(u.href);
        if (host !== u.hostname || !hosts.canScopeSite(hosts.siteOf(host))) return null;
        return {compatibilityOrigin: u.origin, compatibilityHost: host};
      } catch { return null; }
    }
    function validLease(entry, now) {
      return entry && Number.isSafeInteger(entry.started) && entry.started <= now &&
        entry.until === entry.started + REPAIR_MS && entry.until > now;
    }
    function pruneRepairs() {
      const now = Date.now();
      for (const [id, entry] of repairs) if (!validLease(entry, now)) repairs.delete(id);
    }
    async function readRepairs() {
      if (repairReady) return;
      // A navigation during the cold read must still queue behind this work.
      // An empty map is authoritative only once the session has been loaded.
      try {
        if (!C.storage?.session?.get || !C.storage.session.set || !C.tabs?.get || !C.tabs?.sendMessage) return;
        const saved = (await C.storage.session.get(REPAIR))[REPAIR];
        const now = Date.now();
        if (Array.isArray(saved)) for (const entry of saved.slice(0, MAX_REPAIRS)) {
          if (!validLease(entry, now) || !Number.isSafeInteger(entry.id) || entry.id < 0 ||
              typeof entry.origin !== "string" || scopedAddress(entry.origin)?.compatibilityOrigin !== entry.origin) continue;
          const {id, origin, started, until} = entry;
          repairs.set(id, {id, origin, started, until});
        }
        repairStorage = true;
      } catch { repairs.clear(); }
      finally { repairReady = true; }
    }
    function saveRepairs() {
      pruneRepairs();
      return C.storage.session.set({[REPAIR]: [...repairs.values()]});
    }
    async function forgetRepair(id, url) {
      await readRepairs();
      const entry = repairs.get(id);
      if (!entry || (validLease(entry, Date.now()) && scopedAddress(url)?.compatibilityOrigin === entry.origin)) return;
      repairs.delete(id);
      await saveRepairs();
    }
    // Remove on leaving the exact origin, even if the user returns within
    // ten minutes. Listeners are synchronous registrations for MV3 wake-up.
    function changedTab(id, url) {
      if (repairReady && !repairs.has(id)) return;
      return serial(() => forgetRepair(id, url)).catch(() => {});
    }
    C.tabs?.onRemoved?.addListener(id => changedTab(id));
    C.tabs?.onReplaced?.addListener((_next, retired) => changedTab(retired));
    C.tabs?.onUpdated?.addListener((id, info) => {
      if (typeof info?.url === "string") return changedTab(id, info.url);
    });
    async function leaseFor(id, url, popup = false) {
      await readRepairs();
      if (!repairStorage || !Number.isSafeInteger(id) || id < 0 || (!popup && !repairs.has(id))) return {};
      const address = scopedAddress(url);
      if (!address) return {};
      const entry = repairs.get(id);
      if (entry && !validLease(entry, Date.now())) {
        repairs.delete(id);
        await saveRepairs().catch(() => {});
      }
      const active = validLease(entry, Date.now()) && entry.origin === address.compatibilityOrigin;
      if (!popup && !active) return {};
      return {...address, compatibilityUntil: active ? entry.until : 0, ...(popup ? {compatibilityAvailable: true} : {})};
    }
    async function tellPage(id, address, until) {
      let timer;
      try {
        const reply = await Promise.race([
          C.tabs.sendMessage(id, {type: "compatibility-changed", ...address, compatibilityUntil: until}, {frameId: 0}),
          new Promise(resolve => { timer = setTimeout(() => resolve(null), 1500); }),
        ]);
        return reply?.ok === true && reply.compatibilityUntil === until &&
          reply.compatibilityOrigin === address.compatibilityOrigin && reply.compatibilityHost === address.compatibilityHost;
      } catch { return false; } finally { clearTimeout(timer); }
    }
    async function setRepair(message, sender) {
      const {tabId: id, tabUrl, on} = message;
      const address = scopedAddress(tabUrl);
      if (!address || !Number.isSafeInteger(id) || id < 0 || typeof on !== "boolean" ||
          sender.url?.split(/[?#]/, 1)[0] !== OWN + "popup.html" || (sender.frameId != null && sender.frameId !== 0)) {
        return {error: "Open the extension on a secure website to use site repair."};
      }
      await readRepairs();
      if (!repairStorage) return {error: "This browser could not save a temporary site repair."};
      const matches = async () => {
        const current = await C.tabs.get(id).catch(() => null);
        return current?.id === id && current.url === tabUrl && !current.incognito && !current.discarded &&
          (!current.pendingUrl || current.pendingUrl === tabUrl);
      };
      if (!await matches()) return {error: "The page changed. Open Flypaper again on the page you want to repair."};
      pruneRepairs();
      const {compatibilityHost: host, compatibilityOrigin: origin} = address;
      const site = hosts.siteOf(host);
      if (on && (isolationSelected(site) || pausedUntil(site) || !["standard", "strict"].includes(modeFor(site, host)))) {
        return {error: "Site repair is available in Standard and Strict protection."};
      }
      const earlier = repairs.get(id);
      if (earlier && earlier.origin !== origin) return {error: "The site changed. Reopen the popup."};
      if (on && !earlier && repairs.size >= MAX_REPAIRS) return {error: "End a previous site repair first."};
      const started = Date.now(), until = on ? earlier?.until || started + REPAIR_MS : 0;
      if (on) repairs.set(id, earlier || {id, origin, started, until});
      else repairs.delete(id);
      try { await saveRepairs(); } catch {
        if (earlier) repairs.set(id, earlier); else repairs.delete(id);
        return {error: "Could not save the change in this browser session. Try again."};
      }
      if (!(await tellPage(id, address, until)) || !(await matches())) {
        repairs.delete(id);
        await saveRepairs().catch(() => {});
        if (on) await tellPage(id, address, 0);
        return {error: "The page did not confirm the change. Refresh it when safe, then reopen the popup."};
      }
      return {ok: true, ...address, compatibilityUntil: until};
    }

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
        C.tabs.sendMessage(tab.id, {type: "generic", on: !shared.genericOff.has(site) && !pausedUntil(site)}).catch(() => {});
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
          return {site: hosts.siteOf(pageHost), rules: store.activeFor(pageHost).cosmeticRules.map(plain), generic: !shared.genericOff.has(hosts.siteOf(pageHost)),
            scoped: await importedCosmetic.forHost(pageHost), ...await leaseFor(sender.tab.id, sender.url || sender.tab.url)};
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
          return {clean: cleaningOn(hosts.siteOf(pageHost)), mode, ...await leaseFor(sender.tab.id, sender.url || sender.tab.url),
            embeds: mode === "strict" || mode === "noscript" ? dnr.EMBEDS.map((e) => ({id: e.id, name: e.name, domains: [...e.domains]})) : []};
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
          return {scannedDirect: shared.modes.scannedDirect};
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
          return {check: await protectionCheck(), requestedDefaultMode: shared.modes.defaultMode, consent: await consent.on(),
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
        case "set-compatibility": return setRepair(message, sender);
        case "popup-state": {
          const host = hosts.hostOfUrl(message.tabUrl);
          const lists = listsSummary();
          if (!host) return {site: null, lists, policy: {...policy}, preparation: preparationForUrl(message.tabUrl), coverage: LISTS.coverage || {complete: false, missing: ["build metadata"]},
            mode: modeFor(null), siteMode: null, defaultMode: pol.applied ? pol.applied.modes.defaultMode : "unknown", requestedMode: shared.modes.defaultMode, requestedDefaultMode: shared.modes.defaultMode,
            learning: await learnerSummary(), week: await weekTotals(), consent: {on: await consent.on(), tab: null}};
          const now = Date.now();
          const active = store.activeFor(host);
          const report = await blocked.report(message.tabId);
          return {
            host, site: hosts.siteOf(host), lists, ...report, generic: !shared.genericOff.has(hosts.siteOf(host)),
            ...await leaseFor(message.tabId, message.tabUrl, true),
            rebuilt: Boolean((await C.storage.session.get("rebuilt").catch(() => ({}))).rebuilt),
            requestRules: active.requestRules.map(plain), cosmeticRules: active.cosmeticRules.map(plain),
            exceptions: active.exceptions.filter((e) => e.tabId === message.tabId).map((e) => ({...e, msLeft: Math.max(0, e.expiresAt - now)})),
            types: rulesApi.RESOURCE_TYPES,
            categories: Object.fromEntries(Object.entries(dnr.CATEGORIES).filter(([, v]) => v.label).map(([k, v]) => [k, v.label])),
            policy: {...policy}, coverage: LISTS.coverage || {complete: false, missing: ["build metadata"]},
            preparation: preparationFor(hosts.siteOf(host), host),
            isolation: isolationFor(hosts.siteOf(host), host),
            mode: modeFor(hosts.siteOf(host), host), siteMode: pol.applied ? pol.applied.modes.sites[hosts.siteOf(host)] || null : null, defaultMode: pol.applied ? pol.applied.modes.defaultMode : "unknown",
            requestedMode: savedModeFor(hosts.siteOf(host)), requestedDefaultMode: shared.modes.defaultMode,
            paused: pausedUntil(hosts.siteOf(host)), off: pausedUntil(hosts.siteOf(host)) === FOREVER,
            offSites: Object.keys(shared.pauses).filter((s) => shared.pauses[s] === FOREVER).sort(), resumeMode: savedModeFor(hosts.siteOf(host)),
            suspect: pausedUntil(hosts.siteOf(host)) || !suspectOf ? null : suspectOf(message.tabId, hosts.siteOf(host)),
            eased: easing ? easing.forSite(hosts.siteOf(host)) : [],
            strictAllowed: [...(pol.applied && pol.applied.modes.allowHosts[hosts.siteOf(host)] || [])],
            scannedDirect: shared.modes.scannedDirect,
            cleaning: {on: cleaningOn(hosts.siteOf(host)), links: await countsReady.then(() => counts.links.get(message.tabId) || 0),
              cookies: counts.cookies.get(hosts.siteOf(host)) || 0},
            learning: await learnerSummary(), week: await weekTotals(),
            consent: {on: await consent.on(), tab: await consent.tab(message.tabId)},
          };
        }
        case "set-clean": {
          const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
          if (!site || !hosts.canScopeSite(site) || typeof message.on !== "boolean") return {error: "Bad message."};
          const off = new Set(shared.modes.cleanOff);
          if (message.on) off.delete(site); else if (off.size < MAX_MODE_SITES) off.add(site); else return {error: "Too many sites."};
          shared.modes.cleanOff = [...off].sort();
          await saveModes(); await apply();
          const tabs = await C.tabs.query({url: ["http://*/*", "https://*/*"]});
          for (const t of tabs) if (hosts.siteOf(hosts.hostOfUrl(t.url) || "") === site) C.tabs.sendMessage(t.id, {type: "clean-enabled", on: message.on}).catch(() => {});
          return {ok: true, on: message.on};
        }
        case "copy-clean": return copyClean(message.url, message.tabUrl);
        case "pause-site": case "resume-site": {
          // Options turns a site back on with no tab for it, so it names the site.
          const named = message.type === "resume-site" && typeof message.site === "string" ? message.site : null;
          const site = hosts.siteOf(named || hosts.hostOfUrl(message.tabUrl) || "");
          if (!site || !hosts.canScopeSite(site)) return {error: "Open a web page with a safely scoped registrable site first."};
          if (message.type === "pause-site") {
            const forever = message.forever === true;
            if (!forever && isolationSelected(site)) return {error: "Isolation cannot be paused. Choose another site mode explicitly to relax it."};
            // Fixed length; a running pause is not extended (Resume, then Pause again, starts a new one).
            // A timed pause can become "off"; off is already all there is.
            const running = requestedPausedUntil(site);
            if (running && (!forever || running === FOREVER)) return {error: "This site is already paused.", until: running};
            await endPauses();
            if (!(site in shared.pauses) && Object.keys(shared.pauses).length >= MAX_PAUSES) return {error: "Too many sites are paused."};
            shared.pauses[site] = forever ? FOREVER : Date.now() + PAUSE_MINUTES * 60000;
          } else {
            if (!(site in shared.pauses)) return {ok: true, site, until: null};
            delete shared.pauses[site];
          }
          await savePauses(); await apply(); await broadcastSite(site); await markSite(site);
          if (message.type === "pause-site") noteBreakage(site, "pause");
          // The page loads again without the blocking that may have broken it (or with it back, on the way back on).
          if (message.reload === true && !named && Number.isInteger(message.tabId) && message.tabId >= 0 && C.tabs && C.tabs.reload) {
            if (expectReload) expectReload(message.tabId);
            await C.tabs.reload(message.tabId).catch(() => {});
          }
          return {ok: true, site, until: pausedUntil(site)};
        }
        case "set-scanned-direct": {
          if (typeof message.on !== "boolean") return {error: "Bad message."};
          shared.modes.scannedDirect = message.on;
          await saveModes(); await apply();
          return {ok: true, on: shared.modes.scannedDirect};
        }
        case "set-mode": {
          const host = hosts.hostOfUrl(message.tabUrl), site = hosts.siteOf(host || "");
          if (!site || !hosts.canScopeSite(site)) return {error: "Open a web page with a safely scoped registrable site first."};
          if (message.mode !== "default" && !dnr.SITE_MODES.includes(message.mode)) return {error: "Bad message."};
          if (message.mode === "isolated" && !preparedHostScope(site, host)) return {error: "This address cannot be isolated safely with Chrome's domain conditions."};
          if (message.mode === "default") delete shared.modes.sites[site];
          else if (Object.keys(shared.modes.sites).length >= MAX_MODE_SITES && !shared.modes.sites[site]) return {error: "Too many sites have their own mode."};
          else shared.modes.sites[site] = message.mode;
          await saveModes({clearPauseSite: message.mode === "isolated" ? site : null}); await apply();
          if (message.mode === "relaxed") noteBreakage(site, "relax");
          // Rules cannot see what a service worker answers from its cache: clear the site's workers and caches.
          const mode = modeFor(site);
          const cleared = mode === "noscript" || mode === "strict" ? await clearAllowed.then(() => clearWorkers(site)).catch(() => ({ok: false, origins: []})) : null;
          await broadcastSite(site);
          return {ok: true, site, mode, cleared, isolation: isolationFor(site, host)};
        }
        case "set-default-mode": {
          if (message.mode !== "standard" && message.mode !== "strict") return {error: "Bad message."};
          shared.modes.defaultMode = message.mode;
          await saveModes(); await apply();
          return {ok: true, defaultMode: shared.modes.defaultMode};
        }
        case "strict-allow": case "strict-unallow": {
          const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
          const target = hosts.normalizeHost(message.host);
          if (!site || !hosts.canScopeSite(site) || !target || hosts.isSuffixLike(target)) return {error: "Choose a hostname below a public suffix."};
          if (message.type === "strict-allow" && crossesIsolation(site, target)) return {error: ISOLATION_REPAIR_ERROR};
          if (message.type === "strict-allow" && !shared.modes.allowHosts[site] && Object.keys(shared.modes.allowHosts).length >= MAX_MODE_SITES) return {error: "Too many sites have allowed hosts."};
          if (message.type === "strict-allow" && await isThreat(target)) return {error: "This host is on the malware and phishing list; it cannot be allowed from here."};
          const list = new Set(shared.modes.allowHosts[site] || []);
          if (message.type === "strict-allow") { if (list.size >= MAX_ALLOWED_HOSTS) return {error: "Too many allowed hosts for this site."}; list.add(target); }
          else list.delete(target);
          if (list.size) shared.modes.allowHosts[site] = [...list].sort(); else delete shared.modes.allowHosts[site];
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
          noteUndo(party, message.tabUrl);
          saveLearner(true); await afterChange();
          return {ok: true};
        }
        case "learned-undo": {
          // A learned link decoration, first-party cookie or classifier address: never acts or is learned again.
          if (!tiersApi || !["param", "cookie", "url", "collector", "collector-body"].includes(message.kind) || typeof message.subject !== "string") return {error: "Not a learned decision."};
          await learnerLoaded;
          const key = tiersApi.keyOf(message.kind, message.subject);
          if (!tiersApi.get(learn.learning.tiers, key)) return {error: "Not a learned decision."};
          // Feedback names a host: the address's host, the cookie's recipient, or (a link parameter) the site it was undone on.
          const collector = learn.collectorApi?.lookup(learn.learning.collectors, message.subject);
          const undoHost = collector ? new URL(collector.entry.route.origin).hostname : message.kind === "url" ? message.subject.split("/")[0]
            : message.kind === "cookie" ? ((learn.learning.fpCookies.names[message.subject] || {}).party || null)
            : (typeof message.tabUrl === "string" ? siteOfUrl(message.tabUrl) : null);
          tiersApi.undo(learn.learning.tiers, key);
          if (message.kind === "param" && decoApi) decoApi.undo(learn.learning.decorations, message.subject);
          if (message.kind === "cookie" && fpApi) fpApi.undo(learn.learning.fpCookies, message.subject);
          noteUndo(undoHost, message.tabUrl);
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
          const saved = await learn.setEnabled(message.on);
          await afterChange();   // learned decisions stop (or resume) acting at once
          return saved ? {ok: true} : {error: "Learning is off for now. Chrome could not save your choice."};
        }
        case "remove-rule": { const ok = await store.removeRule(message.id); if (ok) await afterChange(); return {ok}; }
        case "set-generic": {
          const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
          if (!site || !hosts.canScopeSite(site)) return {error: "Open a web page with a safely scoped registrable site first."};
          if (typeof message.on !== "boolean") return {error: "Bad message."};
          const next = new Set(shared.genericOff);
          if (message.on) next.delete(site);
          else if (next.size < MAX_GENERIC_OFF) next.add(site);
          else return {error: "Too many sites have ad-slot hiding switched off."};
          await C.storage.local.set({[GENERIC_KEY]: [...next].sort()});
          shared.genericOff = next;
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
        case "ease-block-again": {
          // Rules eased here after they broke the page (worker/easing.js) block on this site again, for good.
          const site = hosts.siteOf(hosts.hostOfUrl(message.tabUrl) || "");
          const named = Array.isArray(message.hosts) ? message.hosts.slice(0, 10) : [message.host];
          const targets = named.map((h) => typeof h === "string" ? hosts.normalizeHost(h) : null);
          if (!easing || !site || !targets.length || targets.some((t) => !t)) return {error: "Bad message."};
          let changed = false;
          for (const target of targets) changed = (await easing.again(site, target, {recompile: false})).had || changed;
          if (changed) await afterChange();
          return {ok: true, site, hosts: targets};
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

    let clearAllowed = Promise.resolve(false);   // the answer to the last request to clear site data
    function handle(message, sender) {
      // Separate authority and queue: DNR/storage recovery cannot block the exact
      // extension-owned privacy page's independent profile-control receipt.
      if (message && typeof message.type === "string" && message.type.startsWith("browser-privacy-")) return handlePrivacy(message, sender);
      if (message && typeof message.type === "string" && message.type.startsWith("site-reset-")) {
        return siteReset ? siteReset.handle(message, sender) : Promise.resolve({error: "Site reset is unavailable."});
      }
      // Consent automation messages are frequent and need no policy queue.
      if (message && root.EGWorkerConsent.TYPES.has(message.type)) return consent.handle(message, sender);
      // Strict and No scripts clear the site's old workers. Ask for that permission now: after the queue the click is spent.
      if (message && message.type === "set-mode" && fromPopup(sender) && ["strict", "noscript", "default"].includes(message.mode)) clearAllowed = root.EGWorkerOptional.ask(C, root.EGWorkerOptional.CLEAR);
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
      learnerLoaded.then(() => breakageSignal(site, signal, {hosts: involved})).catch(() => {});
      // Curated rules that keep breaking this site are eased here (worker/easing.js).
      if (easing) easing.signal(site, signal, {hosts: involved, named: host}).catch(() => {});
    }
    function noteUndo(host, tabUrl) {
      if (!learningOn() || !learn.agg || typeof host !== "string" || !host) return;
      const site = typeof tabUrl === "string" ? siteOfUrl(tabUrl) : null;
      telemetryApi.feedback(learn.agg, {host, signal: "undo", site});
      saveAggSoon();
    }
    async function learnerSummary() {
      if (!learnerApi) return null;
      const state = (await learnerLoaded) || learnerApi.createState();
      const counts = tiersApi && learn.learning ? tiersApi.counts(learn.learning.tiers) : {shadow: 0, active: 0, demoted: 0, undone: 0};
      const collectors = learn.collectorApi && learn.learning ? Object.values(learn.learning.tiers.decisions)
        .filter((d) => learn.collectorApi.KINDS.includes(d.kind)).flatMap((d) => {
          const match = learn.collectorApi.lookup(learn.learning.collectors, d.subject);
          if (!match) return [];
          const {route, name} = match.entry;
          return [{kind: d.kind, subject: d.subject, site: match.site, host: new URL(route.origin).hostname, path: route.path,
            name, mixed: Boolean(match.entry.sites[match.site].mixed), ...decisionState(d.kind, d.subject)}];
        }).slice(0, 120) : [];
      return {on: !state.off, counts,
        learned: learnerApi.learned(state).map(({party, action, sites, why}) => ({party, action, sites: sites.length, why, ...decisionState("party", party)})),
        decorations: decoApi && learn.learning ? decoApi.learned(learn.learning.decorations).map(({name, sites, why}) => ({name, sites: sites.length, why, ...decisionState("param", name)})) : [],
        cookies: fpApi && learn.learning ? fpApi.learned(learn.learning.fpCookies).map(({name, party, sites}) => ({name, party, sites: sites.length, ...decisionState("cookie", name)})) : [],
        urls: [...urlIndex.keys()].map((subject) => ({subject, ...decisionState("url", subject)})).filter((u) => u.state === "acting" || u.state === "stopped").slice(0, 50),
        urlCount: urlIndex.size, collectors};
    }

    // Chrome's onMessage needs sendResponse + `return true` for async replies.
    C.runtime.onMessage.addListener((message, sender, sendResponse) => {
      handle(message, sender).then(sendResponse, (error) => sendResponse({error: String(error && error.message || error)}));
      return true;
    });

    return {handle, broadcast, broadcastSite};
  }

  root.EGWorkerMessages = Object.freeze({create});
})(globalThis);
