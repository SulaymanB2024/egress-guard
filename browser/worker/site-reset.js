/* Explicit site reset. Chrome does not expose a user-cookie-clear event or a top-site cache/storage deletion key.
 * Only the extension's own confirmation page can request this operation. Plan origins on demand, close the
 * confirmed site documents, clear publisher storage and named resource HTTP caches, and report partial failure. */
(function (root) {
  "use strict";
  const TTL = 2 * 60000, MAX_ORIGINS = 512;
  const DATA = {cookies: true, localStorage: true, indexedDB: true, serviceWorkers: true, cacheStorage: true, fileSystems: true};
  const WEB = ["http://*/*", "https://*/*"];
  const sameList = (a, b) => Array.isArray(b) && a.length === b.length && a.every((item, i) => item === b[i]);
  const sameScope = (a, b) => b && a.site === b.site && a.origin === b.origin && sameList(a.publisher, b.publisher) &&
    sameList(a.cache, b.cache) && Array.isArray(b.documents) && a.documents.length === b.documents.length &&
    a.documents.every((doc, i) => doc.id === b.documents[i].id && doc.documentId === b.documents[i].documentId && doc.origin === b.documents[i].origin);
  async function readWithDeadline(work, origin) {
    let timer;
    try {
      return await Promise.race([work, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`A tab at ${origin} could not be read. Open its page, wait for it to load, and review again.`)), 6000);
      })]);
    } finally { clearTimeout(timer); }
  }
  function webOrigin(value) {
    try {
      const url = new URL(value);
      return /^https?:$/.test(url.protocol) && !url.username && !url.password ? url.origin : null;
    } catch { return null; }
  }
  // Serialized in an isolated world. No paths, query strings or resource bodies leave the document.
  function resources() {
    const origins = new Set();
    for (const entry of performance.getEntriesByType("resource")) {
      try {
        const url = new URL(entry.name);
        if (/^https?:$/.test(url.protocol)) origins.add(url.origin);
      } catch { /* another URL scheme */ }
      if (origins.size > 512) return {overflow: true};
    }
    return {origin: location.origin, origins: [...origins]};
  }
  function create({chrome: C, hosts, ownUrl}) {
    let queue = Promise.resolve();
    const siteFor = (origin) => { try { return hosts.siteOf(new URL(origin).hostname); } catch { return null; } };
    async function siteTabs(site) {
      return (await C.tabs.query({url: WEB})).filter((tab) => !tab.incognito && siteFor(tab.url) === site && Number.isInteger(tab.id));
    }
    async function snapshot(tabId) {
      const selected = await C.tabs.get(tabId).catch(() => null);
      const origin = selected && webOrigin(selected.url), site = origin && siteFor(origin);
      if (!selected || selected.incognito || !site || !hosts.canScopeSite(site)) throw new Error("Open a site in your regular Chrome profile first.");
      const tabs = await siteTabs(site);
      if (!tabs.some((tab) => tab.id === tabId)) throw new Error("The selected site tab changed. Open the reset again.");
      const publisher = new Set(), cache = new Set(), documents = [];
      const readTab = async (tab) => {
        const tabOrigin = webOrigin(tab.url);
        if (!tabOrigin || tab.pendingUrl && tab.pendingUrl !== tab.url) throw new Error("A site tab is navigating. Wait for it to finish and review again.");
        const frames = await readWithDeadline(C.scripting.executeScript({target: {tabId: tab.id, allFrames: true}, func: resources, world: "ISOLATED", injectImmediately: true}), tabOrigin);
        return {tab, tabOrigin, frames};
      };
      tabs.sort((a, b) => a.id - b.id);
      const rows = [];
      for (let i = 0; i < tabs.length; i += 4) rows.push(...await Promise.all(tabs.slice(i, i + 4).map(readTab)));
      for (const {tab, tabOrigin, frames} of rows) {
        const top = frames.find((frame) => frame.frameId === 0);
        if (!top || !top.documentId || top.result?.origin !== tabOrigin || !top.result.origins) throw new Error("Could not read the site's open documents. Review the reset again.");
        documents.push({id: tab.id, documentId: top.documentId, origin: tabOrigin});
        publisher.add(tabOrigin);
        for (const frame of frames) {
          if (frame.result?.overflow) throw new Error("The pages have too many resource origins to review in one reset.");
          for (const raw of [frame.result?.origin, ...(frame.result?.origins || [])]) {
            const resource = webOrigin(raw);
            if (!resource) continue;
            cache.add(resource);
            if (siteFor(resource) === site) publisher.add(resource);
          }
          if (cache.size > MAX_ORIGINS) throw new Error("The pages have too many resource origins to review in one reset.");
        }
      }
      for (const resource of publisher) cache.add(resource);
      return {site, origin, documents, publisher: [...publisher].sort(), cache: [...cache].sort()};
    }
    const keyFor = (sender) => `siteReset:${sender.tab.id}`;
    function targetFrom(sender) {
      if (!sender || sender.id !== C.runtime.id || !sender.tab || !Number.isInteger(sender.tab.id) || sender.frameId !== 0 || sender.tab.incognito || typeof sender.url !== "string") return null;
      let url;
      try { url = new URL(sender.url); } catch { return null; }
      if (!sender.url.startsWith(ownUrl) || url.pathname !== "/site-reset.html" || !/^\d+$/.test(url.searchParams.get("tab") || "")) return null;
      const target = Number(url.searchParams.get("tab"));
      return Number.isSafeInteger(target) && target >= 0 && target !== sender.tab.id ? target : null;
    }
    async function run(message, sender, allowed) {
      const tabId = targetFrom(sender);
      if (tabId === null) return {error: "Site reset is available only from its confirmation page."};
      const key = keyFor(sender);
      if (!C.scripting?.executeScript) return {error: "Site reset is unavailable."};
      if (message.type === "site-reset-plan") {
        const scope = await snapshot(tabId), token = crypto.randomUUID();
        await C.storage.session.set({[key]: {scope, token, expires: Date.now() + TTL}});
        return {ok: true, token, site: scope.site, origin: scope.origin, tabs: scope.documents.length, publisher: scope.publisher, cache: scope.cache};
      }
      if (message.type !== "site-reset-confirm" || typeof message.token !== "string") return {error: "Review the reset first."};
      if (!await allowed || !C.browsingData?.remove) return {error: "Site reset is unavailable."};
      const saved = (await C.storage.session.get(key))[key];
      if (!saved || saved.token !== message.token || saved.expires < Date.now()) return {error: "The reset review expired. Review the site again."};
      const scope = await snapshot(tabId);
      // Chrome storage serializes object properties in its own order. Compare the actual document and origin sets.
      if (!sameScope(scope, saved.scope)) return {error: "The site's open documents or resource origins changed. Review the new scope first."};
      await C.storage.session.remove(key); // a confirmation cannot be replayed
      const ids = scope.documents.map((doc) => doc.id);
      let tabsClosed = false, siteCleared = false, cacheCleared = false;
      try {
        const current = await Promise.all(ids.map(async (id) => ({
          tab: await C.tabs.get(id),
          frame: await C.webNavigation.getFrame({tabId: id, frameId: 0}).catch(() => null),
        })));
        if (current.some(({tab, frame}, i) => !tab || tab.incognito || webOrigin(tab.url) !== scope.documents[i].origin ||
            tab.pendingUrl && tab.pendingUrl !== tab.url || frame?.documentId !== scope.documents[i].documentId)) {
          throw new Error("A reviewed tab changed. Review the reset again.");
        }
        await C.tabs.remove(ids);
        tabsClosed = true;
        if ((await siteTabs(scope.site)).length) throw new Error("A new tab opened on this site. Close it and review the reset again.");
        await C.browsingData.remove({origins: scope.publisher}, DATA);
        siteCleared = true;
        await C.browsingData.remove({origins: scope.cache}, {cache: true});
        cacheCleared = true;
      } catch (error) {
        return {error: `Reset incomplete. ${tabsClosed ? "Site tabs closed. " : ""}${siteCleared ? "Site data cleared. " : ""}${error.message || "Chrome could not finish the reset."}`,
          origin: scope.origin, tabsClosed, siteCleared, cacheCleared};
      }
      return {ok: true, site: scope.site, origin: scope.origin, tabsClosed, siteCleared, cacheCleared};
    }
    function handle(message, sender) {
      // Clearing site data is an optional permission, asked for here while the confirming click still counts.
      const allowed = message.type === "site-reset-confirm" && targetFrom(sender) !== null ? root.EGWorkerOptional.ask(C, root.EGWorkerOptional.CLEAR) : false;
      const result = queue.then(() => run(message, sender, allowed)).catch((error) => ({error: error.message || "Could not prepare the site reset."}));
      queue = result.then(() => undefined);
      return result;
    }
    if (C.tabs?.onRemoved) C.tabs.onRemoved.addListener((tabId) => C.storage.session.remove(`siteReset:${tabId}`).catch(() => {}));
    return {handle};
  }
  root.EGWorkerSiteReset = Object.freeze({create});
})(globalThis);
