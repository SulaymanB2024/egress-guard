/* Cookie prompts, in the service worker: never more than what is necessary.
 * vendor/autoconsent (DuckDuckGo, MPL-2.0, unmodified) finds the consent prompt in each frame and runs its reject steps.
 * This worker answers it with rules and an opt-out-only config (never optIn; heuristicMode "reject", never the tiers that
 * click acknowledge or accept), runs its page snippets, and then reads back what the site actually stored
 * (core/consent-verify.js), after a prompt and on every page load. A stored acceptance, including an old one or a site's
 * default for US visitors, is rewritten to necessary-only where the tool's record allows it, or removed so the prompt
 * returns and is rejected. consent-guard.js cancels scripted accept clicks inside prompts. Pause turns all of it off.
 *
 * The automation is not in every frame. It costs about 15 ms of script per frame, so the worker injects it only where a
 * prompt is likely:
 *   - a frame whose address one of autoconsent's site-specific rules names;
 *   - a frame that loads a consent vendor's script, or a frame from a consent vendor;
 *   - a frame where consent-guard.js sees a cookie or consent element as the page loads.
 * Every other page pays nothing. The stored-choice read-back still runs on every top-level page, from navigation commit.
 *
 * This module owns the setting (storage.local egressGuardConsent), the per-tab record (storage.session consent:<tabId>),
 * the read-back timers and the cached prompt rules. The worker routes TYPES messages to handle() and hears back each
 * outcome: rejected, reject_failed, accept_vetoed, stored_rejected, stored_accept_fixed, stored_accept_left, and
 * confirmed (once per answered prompt, when reading back what the site saved shows the rejection was kept). */
(function (root) {
  "use strict";
  const KEY = "egressGuardConsent";        // storage.local {off: true} only when the user switched it off
  const TYPES = new Set(["init", "eval", "cmpDetected", "popupFound", "optOutResult", "optInResult", "selfTestResult",
    "autoconsentDone", "autoconsentError", "report", "visualDelay", "eg-consent-veto", "eg-consent-likely"]);
  const BUNDLE = "vendor/autoconsent/content.bundle.js";
  // Consent vendors' own hosts: a frame that loads their script, or is one of their frames, is showing a prompt.
  const CMP_HOSTS = Object.freeze(["cookielaw.org", "onetrust.com", "cookiebot.com", "cookiebot.eu", "usercentrics.eu", "usercentrics.com",
    "didomi.io", "privacy-mgmt.com", "sourcepoint.com", "sp-prod.net", "consensu.org", "cmp.quantcast.com", "cmp.inmobi.com", "trustarc.com",
    "truste.com", "iubenda.com", "osano.com", "termly.io", "cookieyes.com", "cdn-cookieyes.com", "axept.io", "ketchcdn.com", "ketchjs.com",
    "cookiehub.net", "cookie-script.com", "cookiefirst.com", "consentmanager.net", "cookieinformation.com", "civiccomputing.com",
    "uniconsent.com", "consentframework.com", "privacymanager.io", "clym-sdk.net", "transcend-cdn.com", "fundingchoicesmessages.google.com"]);
  const MAX_INJECTED = 512;                // documents already given the automation; bounded, and guarded in the page too
  const CONFIG = Object.freeze({autoAction: "optOut", enablePrehide: true, enableCosmeticRules: true, enableGeneratedRules: true,
    enablePopupMutationObserver: true, detectRetries: 20, isMainWorld: false, prehideTimeout: 2000, heuristicMode: "reject",
    logs: {lifecycle: false, rulesteps: false, detectionsteps: false, evals: false, errors: false, messages: false, waits: false}});

  /**
   * @param {object} deps chrome; hosts (core/hosts.js); whenReady() resolving once the worker's policy is loaded;
   *   ownUrl, this extension's fixed-id origin; autoconsent and verify (vendor/autoconsent, core/consent-verify.js),
   *   either may be null; isPaused(site); onOutcome(url, outcome).
   */
  /**
   * The sites autoconsent's address patterns name, read from the patterns' literal host names rather than by running
   * them: one expression of all ~960 patterns takes over a second on some addresses (backtracking), and a site index is
   * one lookup per navigation. A pattern such as airbnb\.[a-z.]+ contributes its stem ("airbnb"); (a|b)\.com gives both.
   * Naming a few more sites than the patterns would is harmless: those pages only get the automation.
   */
  function ruleSites(compact, hosts) {
    const sites = new Set(), stems = new Set();
    const add = (name) => { const h = hosts.normalizeHost(name), site = h && hosts.siteOf(h); if (site) sites.add(site); };
    for (const rule of (compact && compact.r) || []) {
      const source = typeof rule[3] === "string" ? rule[3].toLowerCase() : "";
      if (!source) continue;
      for (const m of source.matchAll(/((?:[a-z0-9-]+\\\.)+[a-z0-9-]+)/g)) add(m[1].replace(/\\\./g, "."));
      for (const m of source.matchAll(/\(((?:[a-z0-9-]+\|)+[a-z0-9-]+)\)\\\.((?:[a-z0-9-]+\\\.)*[a-z0-9-]+)/g)) {
        for (const label of m[1].split("|")) add(`${label}.${m[2].replace(/\\\./g, ".")}`);
      }
      for (const m of source.matchAll(/([a-z0-9-]+)\\\.[[(]/g)) if (m[1].length > 2 && m[1] !== "www") stems.add(m[1]);
    }
    return {sites, stems};
  }

  function create({chrome: C, hosts, whenReady, ownUrl, autoconsent: AC = null, verify = null, isPaused, onOutcome}) {
    let promptRules = null, prefs = null;   // the packaged prompt rules, read once per worker start
    let sitePattern = null;                 // the sites the rules' address patterns name, indexed once per worker start
    const injected = new Set();
    const rulesFile = () => promptRules || (promptRules = fetch(ownUrl + "vendor/autoconsent/compact-rules.json").then((r) => r.json()));
    async function on() {
      if (!prefs) prefs = C.storage.local.get(KEY).then((r) => r[KEY] || {}, () => ({}));
      return !(await prefs).off;
    }
    async function set(value) {
      await C.storage.local.set({[KEY]: value ? {} : {off: true}});
      prefs = null;
    }
    const keyOf = (tabId) => `consent:${tabId}`;
    async function tab(tabId) { return (await C.storage.session.get(keyOf(tabId)).catch(() => ({})))[keyOf(tabId)] || null; }
    async function note(tabId, change) {
      const current = (await tab(tabId)) || {};
      await C.storage.session.set({[keyOf(tabId)]: {...current, ...change, at: Date.now()}}).catch(() => {});
    }
    const verifyTimers = new Map();
    function scheduleVerify(tabId, delay) {
      clearTimeout(verifyTimers.get(tabId));
      verifyTimers.set(tabId, setTimeout(() => { verifyTimers.delete(tabId); verifyTab(tabId).catch(() => {}); }, delay));
    }
    if (C.tabs && C.tabs.onRemoved) C.tabs.onRemoved.addListener((tabId) => {
      clearTimeout(verifyTimers.get(tabId)); verifyTimers.delete(tabId);
      C.storage.session.remove(keyOf(tabId)).catch(() => {});
    });

    /** Whether a site-specific or frame rule names this address's site (see ruleSites). */
    function namedBySiteRule(url) {
      if (!sitePattern) sitePattern = rulesFile().then((compact) => ruleSites(compact, hosts)).catch(() => { sitePattern = null; return null; });
      const host = hosts.hostOfUrl(url), site = host && hosts.siteOf(host);
      return sitePattern.then((index) => Boolean(index && site && (index.sites.has(site) || index.stems.has(site.split(".")[0]))));
    }
    const fromVendor = (url) => {
      const host = hosts.hostOfUrl(url);
      return Boolean(host) && CMP_HOSTS.some((h) => host === h || host.endsWith(`.${h}`));
    };

    /** Runs the automation in one document, once. The page-side flag survives a worker restart; `injected` saves the call. */
    async function inject(tabId, frameId, documentId, url) {
      if (!AC || !C.scripting || !C.scripting.executeScript || !Number.isInteger(tabId) || tabId < 0) return false;
      const key = documentId || `${tabId}:${frameId}:${url}`;
      if (injected.has(key)) return false;
      if (injected.size >= MAX_INJECTED) injected.delete(injected.values().next().value);
      injected.add(key);                     // before any await: a vendor's second request must not inject twice
      await whenReady();
      const host = hosts.hostOfUrl(url), site = host && hosts.siteOf(host);
      if (!site || !(await on()) || isPaused(site)) { injected.delete(key); return false; }
      const target = documentId ? {tabId, documentIds: [documentId]} : {tabId, frameIds: [Number.isInteger(frameId) ? frameId : 0]};
      try {
        const [first] = await C.scripting.executeScript({target, injectImmediately: true,
          func: () => { if (globalThis.__egConsentRun) return false; globalThis.__egConsentRun = true; return true; }});
        if (!first || first.result !== true) return false;
        await C.scripting.executeScript({target, injectImmediately: true, files: [BUNDLE]});
        return true;
      } catch { return false; }
    }

    /** Every top-level page: the per-tab record, and a read-back of what an earlier visit stored, prompt or not. */
    async function pageRecord(tabId, url) {
      await whenReady();
      const host = hosts.hostOfUrl(url), site = host && hosts.siteOf(host);
      const enabled = Boolean(AC && site && await on() && !isPaused(site));
      await C.storage.session.set({[keyOf(tabId)]: {url, site, state: enabled ? "watching" : "off", at: Date.now()}}).catch(() => {});
      if (enabled) scheduleVerify(tabId, 4000);
    }

    async function committed(d) {
      if (!Number.isInteger(d.tabId) || d.tabId < 0) return;
      if (d.frameId === 0) await pageRecord(d.tabId, d.url);
      if (fromVendor(d.url) || await namedBySiteRule(d.url)) await inject(d.tabId, d.frameId, d.documentId, d.url);
    }
    if (C.webNavigation && C.webNavigation.onCommitted) {
      C.webNavigation.onCommitted.addListener((d) => { committed(d).catch(() => {}); }, {url: [{schemes: ["http", "https"]}]});
    }
    if (C.webRequest && C.webRequest.onBeforeRequest) {
      C.webRequest.onBeforeRequest.addListener((d) => {
        const page = d.documentUrl || (d.initiator ? `${d.initiator}/` : "");
        if (page) inject(d.tabId, d.frameId, d.documentId, page).catch(() => {});
      }, {urls: CMP_HOSTS.map((h) => `*://*.${h}/*`), types: ["script", "xmlhttprequest"]});
    }

    async function handle(msg, sender) {
      if (sender.id !== C.runtime.id || !sender.tab || !Number.isInteger(sender.tab.id)) return {};
      const tabId = sender.tab.id, frameId = Number.isInteger(sender.frameId) ? sender.frameId : 0;
      const url = sender.url || (sender.origin ? `${sender.origin}/` : "");
      const reply = (m) => C.tabs.sendMessage(tabId, m, {frameId}).catch(() => {});
      switch (msg.type) {
        case "init": {
          await whenReady();
          const host = hosts.hostOfUrl(url), site = host && hosts.siteOf(host);
          const enabled = Boolean(AC && site && await on() && !isPaused(site));
          // Navigation commit already made this page's record and scheduled its read-back; only a page without one
          // (committed while the worker was starting) gets them here.
          if (frameId === 0 && ((await tab(tabId)) || {}).url !== url) await pageRecord(tabId, url);
          let rules = {autoconsent: []};
          if (enabled) {
            try { rules = {autoconsent: [], compact: AC.filterCompactRules(await rulesFile(), {url, mainFrame: frameId === 0})}; }
            catch { promptRules = null; }
          }
          reply({type: "initResp", rules, config: {...CONFIG, enabled: enabled && Boolean(rules.compact)}});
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
          await note(tabId, {cmp: String(msg.cmp || "").slice(0, 60), state: "prompt"});
          return {};
        case "optOutResult":
          await note(tabId, {state: msg.result ? "rejected" : "failed", ...(msg.result && msg.scheduleSelfTest ? {selfTestFrame: frameId} : {})});
          onOutcome(url, msg.result ? "rejected" : "reject_failed");
          return {};
        case "autoconsentDone": {
          const entry = (await tab(tabId)) || {};
          await note(tabId, {cmp: String(msg.cmp || entry.cmp || "").slice(0, 60), state: msg.isCosmetic ? "hidden" : "rejected"});
          if (Number.isInteger(entry.selfTestFrame)) C.tabs.sendMessage(tabId, {type: "selfTest"}, {frameId: entry.selfTestFrame}).catch(() => {});
          scheduleVerify(tabId, 1500);
          return {};
        }
        case "selfTestResult": await note(tabId, {selfTest: Boolean(msg.result)}); return {};
        case "autoconsentError": await note(tabId, {error: true}); return {};
        case "eg-consent-likely":
          await inject(tabId, frameId, sender.documentId, url);
          return {};
        case "eg-consent-veto": {
          const entry = (await tab(tabId)) || {};
          await note(tabId, {vetoes: (entry.vetoes || 0) + 1});
          onOutcome(url, "accept_vetoed");
          return {};
        }
        default: return {};   // report, cmpDetected, visualDelay, optInResult
      }
    }

    async function verifyTab(tabId) {
      const entry = await tab(tabId);
      if (!verify || !entry || !hosts.hostOfUrl(entry.url)) return;
      const jar = await C.cookies.getAll({url: entry.url}).catch(() => []);
      const cookies = Object.fromEntries(jar.map((c) => [c.name, c.value]));
      let storage = {};
      try {
        const [out] = await C.scripting.executeScript({target: {tabId, frameIds: [0]}, args: [verify.STORAGE_KEYS], func: (keys) => {
          const found = {};
          for (const key of keys) { try { const v = localStorage.getItem(key); if (v) found[key] = v.slice(0, 8192); } catch { /* storage blocked */ } }
          return found;
        }});
        storage = (out && out.result) || {};
      } catch { /* the page navigated or cannot be scripted */ }
      const verdict = verify.verdict(cookies, storage);
      let fixed = 0;
      if (verdict.state === "accepted" && await on() && !isPaused(entry.site)) {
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
      await note(tabId, {verified: verdict.state, tools: verdict.tools.map((t) => `${t.tool}: ${t.state}`).slice(0, 6), fixed, ...(confirmed ? {confirmed: true} : {})});
      if (confirmed) onOutcome(entry.url, "confirmed");
      if (verdict.state === "accepted" || verdict.state === "rejected") onOutcome(entry.url, verdict.state === "accepted" ? (fixed ? "stored_accept_fixed" : "stored_accept_left") : `stored_${verdict.state}`);
    }

    return {handle, on, set, tab};
  }

  root.EGWorkerConsent = Object.freeze({KEY, TYPES, CONFIG, CMP_HOSTS, BUNDLE, ruleSites, create});
})(globalThis);
