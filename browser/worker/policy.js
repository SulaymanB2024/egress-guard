/* The reconciled browser policy: saved intent (rules, site modes, pauses, temporary permissions, Client Hints) compiled to
 * declarativeNetRequest rules, written, read back from Chrome and only then recorded as an applied receipt. It owns the
 * receipt (`applied`, `policy`), the temporary-permission grants, navigation prewarming, the one queue that serializes
 * rule changes (`serial`, `sync`) and the recovery alarm. The saved modes and pauses stay with the worker, which hands
 * them in through `shared`. create() starts the first reconciliation (`ready`), so the worker calls it once, at top level. */
(function (root) {
  "use strict";

  /**
   * @param {object} deps chrome; hosts (core/hosts.js); dnr (core/dnr.js); lists (build metadata); ownUrl; hardeningApi (core/privacy-hardening.js, or null);
   *   store (core/store.js RuleStore); learn (worker/learning.js API); shared (the worker's `modes` and `pauses`, read and replaced through it);
   *   alarm, continueMinutes and the *Base/passMs ids the worker also uses; the worker's mode, pause and threat helpers, called later, never during create.
   */
  function create({chrome: C, hosts, dnr, lists: LISTS, ownUrl: OWN, hardeningApi, store, learn, shared,
    ALARM, CONTINUE_MINUTES, CONTINUE_BASE, EMBED_BASE, PASS_BASE, PASS_MS,
    loadGenericOff, loadModes, saveModes, loadPauses, savePauses, effectiveModes, crossesIsolation, retireNoise, isThreat, broadcastSite, easing = null}) {
    const {learnerApi, tiersApi, decoApi, collectorApi, LEARNED_URLS, LEARNED_BASE, DECORATION_BASE, URL_OVERRIDE_BASE, COLLECTOR_BASE, urlIndex, learnerLoaded} = learn;
    // What the last reconcile compiled, for naming the rule behind a block (the blocked log reads these).
    let sources = {};                 // dynamic rule id -> store id
    let allowIds = new Set();         // dynamic rule ids whose action is allow
    let modeKinds = {};               // dynamic rule id -> popup category (or null)
    let decorationIds = new Set();    // dynamic rule ids that cut learned link decorations
    // ---- reconciled browser policy -----------------------------------------------------------
    // A saved preference is intent. Only read-back from DNR makes it an applied receipt.
    // Dynamic and session updates are individually atomic, not a transaction together.
    // Revoke session permissions first, install denies, then add journaled permissions.
    const CONTROLLER_KEY = "egressGuardController";
    const GRANT_KEY = "egressGuardGrants";
    const RECOVERY_ALARM = "eg-reconcile";
    const ENDPOINT_BASE = 400000;
    const PERSISTENT_ALLOW_BASE = 600000;
    const EASE_BASE = 700000;         // curated rules eased on one site after they broke it (worker/easing.js)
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
    const bank = root.EGDynamicBank ? root.EGDynamicBank.create({chrome: C, metadata: LISTS.dynamicBank, ownUrl: OWN,
      build: LISTS.build || "source", staticRules: LISTS.coverage?.globalPool?.guaranteedStaticRules}) : null;
    const policy = {state: "pending", desiredRevision: null, savedRevision: null, appliedRevision: null,
      error: null, grantsPending: false, expirySemantics: "scheduled", warnings: [], topPartyCoverage: "unknown", ...(bank ? {bank: bank.status} : {})};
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
      try {
        const D = C.declarativeNetRequest;
        observed = (await (bank?.active ? D.getDynamicRules({ruleIds: hardeningApi.compile({enabled: true}).map((r) => r.id)}) : D.getDynamicRules()))
          .filter(rule => hardeningApi.ownsRuleId(rule.id));
      }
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
      const requested = site && shared.modes.sites[site] === "isolated";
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
        if (shared.modes.defaultMode !== "strict") return;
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
        store.exceptions = []; shared.pauses = {};
        policy.warnings.push("Temporary permissions were revoked after an extension or policy-bundle update.");
      }
      for (const site of Object.keys(shared.pauses)) if (shared.modes.sites[site] === "isolated") delete shared.pauses[site];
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
      const bankRules = bank?.count || 0, bankRegex = bank?.regexCount || 0;
      const dynamicLimit = (D.MAX_NUMBER_OF_DYNAMIC_RULES || 30000) - (bank?.active ? root.EGDynamicBank.HEADROOM : 0);
      if (bank && dynamicRules.some((rule) => bank.ownsRuleId(rule.id))) throw new Error("Policy rule ID overlaps the guaranteed list bank.");
      if (dynamicRules.length + bankRules > dynamicLimit || unsafe > (D.MAX_NUMBER_OF_UNSAFE_DYNAMIC_RULES || 5000)) throw new Error("Policy exceeds Chrome's dynamic-rule capacity or the reserved list-bank headroom. Reduce site overrides; the previous applied rules remain active.");
      if (sessionRules.length > (D.MAX_NUMBER_OF_SESSION_RULES || 5000)) throw new Error("Policy exceeds Chrome's session-rule capacity. Revoke an unused permission first.");
      if (dynamicRules.filter((r) => r.condition.regexFilter).length + bankRegex > (D.MAX_NUMBER_OF_REGEX_RULES || 1000) ||
          sessionRules.filter((r) => r.condition.regexFilter).length > (D.MAX_NUMBER_OF_REGEX_RULES || 1000)) throw new Error("Policy exceeds Chrome's regular-expression rule capacity.");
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
      const nextModes = clone(shared.modes);
      let changed = false;
      for (const [site, names] of Object.entries(nextModes.allowHosts)) {
        const keep = [];
        for (const name of names) if (!(await isThreat(name))) keep.push(name);
        if (keep.length !== names.length) { changed = true; if (keep.length) nextModes.allowHosts[site] = keep; else delete nextModes.allowHosts[site]; }
      }
      if (changed) {
        shared.modes = nextModes;
        await saveModes().catch((error) => { shared.modes = nextModes; policy.warnings.push(`Threat reclassification could not be saved: ${String(error.message || error)}`); });
      }
      if (rollback) {
        grants = []; shared.pauses = {}; prewarmContexts.clear();
        policy.warnings.push("The system clock moved backwards; temporary permissions were revoked.");
        await savePauses().catch(() => { shared.pauses = {}; });
      }
      let expiredPause = false;
      for (const [site, until] of Object.entries(shared.pauses)) if (until <= now || shared.modes.sites[site] === "isolated") { delete shared.pauses[site]; expiredPause = true; }
      if (expiredPause) {
        const desired = clone(shared.pauses);
        await savePauses().catch((error) => { shared.pauses = desired; policy.warnings.push(`Expired pauses could not be saved: ${String(error.message || error)}`); });
      }
    }

    /**
     * Dynamic rules for learned decisions that act (core/tiers.js): parties, link decorations, lifted classifier addresses.
     * None while the user has learning switched off: that switch stops every learned decision at once, not only new learning.
     */
    async function compileLearned() {
      const state = (await learnerLoaded) || learnerApi.createState();
      if (state.off) return [];
      if (!tiersApi || !learn.learning) return learnerApi.compile(state, {firstId: LEARNED_BASE, priority: dnr.PRIORITY.learned});
      const rules = learnerApi.compile(state, {firstId: LEARNED_BASE, priority: dnr.PRIORITY.learned, enforced: tiersApi.enforced(learn.learning.tiers, "party")});
      if (decoApi) rules.push(...decoApi.compile(tiersApi.enforced(learn.learning.tiers, "param"), {firstId: DECORATION_BASE, priority: dnr.PRIORITY.params, state: learn.learning.decorations}));
      if (collectorApi && learn.learning.collectors) {
        const modes = effectiveModes();
        rules.push(...collectorApi.compile(learn.learning.collectors,
          collectorApi.KINDS.flatMap((kind) => tiersApi.enforced(learn.learning.tiers, kind)),
          {firstId: COLLECTOR_BASE, priority: dnr.PRIORITY.easylist,
            excludedSites: [...modes.cleanOff, ...Object.keys(modes.sites).filter((site) => modes.sites[site] === "relaxed")],
            ownParty: (party) => learnerApi.ownSite(state, party)}));
      }
      // A classifier address lifted on some site cannot keep its static rule (static rules have no per-site exceptions):
      // that rule is switched off and replaced by a dynamic one that skips those sites.
      let id = URL_OVERRIDE_BASE;
      for (const {subject, tier, off} of tiersApi.enforced(learn.learning.tiers, "url")) {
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
      if (!urlIndex.size || !D.updateStaticRules || !D.getDisabledRuleIds || !tiersApi || !learn.learning) return;
      const want = {T1: new Set(), T2: new Set()}, all = {T1: [], T2: []}, on = learn.learningOn();
      for (const [, entry] of urlIndex) {
        all.T1.push(entry.id);
        if (entry.max === "T2") all.T2.push(entry.id);
        const d = tiersApi.get(learn.learning.tiers, entry.key);
        if (on && d && !d.undone && !d.demoted && !d.off.length && d.tier !== "T0") want[d.tier].add(entry.id);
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

    async function reconcile({audit = false} = {}) {
      const D = C.declarativeNetRequest;
      const now = Date.now(), rollback = now < lastWall - 1000;
      const repair = audit || policy.state === "degraded";
      lastWall = Math.max(lastWall, now);
      policy.state = "pending"; policy.error = null;
      const [tabs, dynamicView, currentSession] = await Promise.all([readTabs(), bank ? bank.readCurrent({audit: repair}) : D.getDynamicRules().then(policy => ({policy})), D.getSessionRules()]);
      const currentDynamic = dynamicView.policy;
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
      // Eased rules stand only where the curated lists are what blocks: a site on Strict, No scripts or Isolation blocks
      // by its own rules (priority 7), which an eased allow would otherwise lift.
      const listsOnly = (site) => ["standard", "relaxed"].includes(requestedModes.sites[site] || requestedModes.defaultMode || "standard");
      const easedRules = easing ? (await easing.loaded, easing.compile({firstId: EASE_BASE, now, only: listsOnly})) : [];
      const wantedDynamic = [...compiled.rules, ...siteModes.rules, ...hardeningRules, ...learnedRules, ...easedRules];
      const wantedSession = [...grants.flatMap(rulesForGrant), ...persistent.rules, ...endpointRules];
      const snapshot = {schema: 2, epoch: EPOCH, modes: clone(shared.modes), effectiveModes: requestedModes, pauses: clone(shared.pauses), rules: store.snapshot(), topSites,
        preparationSchema: 1, preparationHold: siteModes.preparationHold, preparedSites: siteModes.preparedSites, privacyHardening: clone(hardening)};
      const revision = await digest({...snapshot, grants, dynamic: wantedDynamic, session: wantedSession});
      policy.desiredRevision = revision;
      // Validate the packaged bank before native mutation. A version-identical bank is not reinstalled.
      const bankPlan = bank ? await bank.prepare(dynamicView) : null;
      checkQuota(wantedDynamic, wantedSession);

      // Revocations precede permission additions and dynamic changes. Unknown rules,
      // including rules from older extension versions, are removed unconditionally.
      const remove = currentSession.filter((old) => !wantedSession.some((r) => canonical(r) === canonical(old))).map((r) => r.id);
      if (remove.length) await D.updateSessionRules({removeRuleIds: remove});
      const policyChanged = !sameRules(currentDynamic, wantedDynamic);
      if (policyChanged || bankPlan?.changed) {
        if (bank) await bank.beforeMutation(dynamicView, bankPlan);
        // A list-generation change and policy changes share one atomic native transaction. Routine policy changes
        // replace only their own IDs and leave the guaranteed bank (including its rule IDs) alone.
        await D.updateDynamicRules({removeRuleIds: [...(policyChanged ? currentDynamic.map((r) => r.id) : []), ...(bankPlan?.removeRuleIds || [])],
          addRules: [...(policyChanged ? wantedDynamic : []), ...(bankPlan?.addRules || [])]});
        // A successful mutation invalidates the old receipt immediately. If the
        // readback fails, neither old nor requested policy is attested as current.
        forgetDynamicReceipt();
      }
      const checkedDynamic = bank ? await bank.readback(dynamicView, bankPlan, wantedDynamic, policyChanged) : await D.getDynamicRules();
      if (!sameRules(checkedDynamic, wantedDynamic)) throw new Error("Chrome did not confirm the requested dynamic policy.");
      // Dynamic modes are independently confirmed even if a later session/storage step fails.
      applied = {...snapshot, revision, dynamicDigest: await digest(checkedDynamic), observedAt: now, clockHighWater: lastWall};
      policy.dynamicRevision = revision; policy.appliedRevision = null;
      policy.topPartyCoverage = siteModes.preparationHold ? "closed-until-prepared" : "explicit-top-sites";
      sources = compiled.sources; modeKinds = {...siteModes.kinds, ...Object.fromEntries(hardeningRules.map(rule => [rule.id, "client-hints"])),
        ...Object.fromEntries(learnedRules.map((rule) => [rule.id, rule.action.type !== "block" ? null :
          rule.id >= COLLECTOR_BASE ? "learned-collector" : rule.id >= URL_OVERRIDE_BASE ? "learned-browser-T2" : "learned"])),
        ...Object.fromEntries(easedRules.map((rule) => [rule.id, null]))};
      decorationIds = new Set(learnedRules.filter((rule) => rule.id >= DECORATION_BASE && rule.id < URL_OVERRIDE_BASE).map((rule) => rule.id));
      allowIds = new Set(compiled.rules.filter((r) => r.action.type !== "block").map((r) => r.id));
      if (bank) await bank.confirm(checkedDynamic);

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

    async function apply(options = {}) {
      try {
        if (!loaded) await loadState();
        await reconcile(options);
        for (const site of endedWhileAsleep.splice(0)) await broadcastSite(site);
      } catch (error) {
        noteError(error);
        await revokeSessionOnFailure();
        // If even loading preferences failed, strip legacy permissive dynamic rules;
        // retain blocks/headers. No unknown stored permission is trusted by default.
        if (bank) {
          try { await bank.revokeUnconfirmed({allPolicy: !loaded, error}); } catch { policy.grantsPending = true; }
        } else if (!loaded) {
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
    function sync(options = {}) { return serial(() => apply(options)); }
    // Initialization never permanently poisons the message handlers. A recovery
    // alarm and the popup's Retry run the same idempotent reconciliation again.
    const ready = sync().catch(() => undefined);

    async function schedule() {
      await C.alarms.clear(ALARM);
      const now = Date.now();
      const times = [...store.rules, ...store.exceptions, ...grants].map((x) => x.expiresAt)
        .concat(Object.values(shared.pauses), [...prewarmContexts.values()].map((entry) => entry.expiresAt)).filter((t) => Number.isFinite(t) && t > now);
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

    return {
      RECOVERY_ALARM, EMBED_MS, policy, knownTabs, prewarmContexts, clone, noteError, serial, sync, ready, apply, schedule, readTabs,
      hardeningStatus, setHardeningNow, retryHardeningNow, preparedHostScope, preparationFor, preparationForUrl, isolationFor, prewarm,
      saveEndpointRevocations, continues, changeGrantsNow, changeGrants, dropEndpointsNow, dropEndpoints, nextGrantId, addContinue, dropContinues,
      ownsBankRule: (id) => Boolean(bank && bank.ownsRuleId(id)), bankCategory: (id) => bank ? bank.category(id) : null,
      // State that is reassigned as policy loads and applies: read it through these, never keep a copy.
      get loaded() { return loaded; },
      get restoredSessions() { return restoredSessions; },
      get applied() { return applied; },
      get grants() { return grants; },
      set grants(value) { grants = value; },
      get sources() { return sources; },
      get allowIds() { return allowIds; },
      get modeKinds() { return modeKinds; },
      get decorationIds() { return decorationIds; },
    };
  }

  root.EGWorkerPolicy = Object.freeze({create});
})(globalThis);
