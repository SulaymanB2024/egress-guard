/* MAIN-world scripts are shipped code, registered only on admitted sites.
 * Pausing/Relaxed unregisters scripts before the next load. Already-executed
 * page code cannot be undone reliably, which is why Page not working? reloads.
 * YouTube's existing script stays the sole player-schedule implementation. */
(function (root) {
  "use strict";
  const BUILTIN = Object.freeze([
    {id: "eg-youtube", site: "youtube.com", file: "page-youtube.js", allFrames: true,
      matches: ["https://www.youtube.com/*", "https://m.youtube.com/*", "https://music.youtube.com/*"]},
    {id: "eg-youtube-nocookie", site: "youtube-nocookie.com", alsoOff: "youtube.com", file: "page-youtube.js", allFrames: true,
      matches: ["https://www.youtube-nocookie.com/*"]},
  ]);
  const managed = id => id === "eg-youtube" || id === "eg-youtube-nocookie" || /^eg-sl-[0-9a-f]{20}$/.test(id);
  const sorted = value => JSON.stringify([...(value || [])].sort());
  function same(current, want) {
    return current && current.world === "MAIN" && current.runAt === "document_start" &&
      Boolean(current.allFrames) === Boolean(want.allFrames) &&
      current.persistAcrossSessions !== false && !current.matchOriginAsFallback &&
      sorted(current.js) === sorted(want.js) && sorted(current.matches) === sorted(want.matches) &&
      sorted(current.excludeMatches) === sorted(want.excludeMatches);
  }
  function registration(s) {
    return {id: s.id, js: [s.file], matches: [...s.matches],
      ...(s.excludeMatches?.length ? {excludeMatches: [...s.excludeMatches]} : {}),
      runAt: "document_start", world: "MAIN", allFrames: Boolean(s.allFrames),
      matchOriginAsFallback: false, persistAcrossSessions: true};
  }
  function create({chrome: C, imported = root.EGScriptletRegistrations || [], offSites, standsDown, keys = [], onResult = () => {}}) {
    const S = C.scripting;
    const specs = [...BUILTIN, ...imported];
    let tail = Promise.resolve(), last = {available: false};
    const available = Boolean(S && S.registerContentScripts && S.getRegisteredContentScripts && S.unregisterContentScripts);
    // Read actual registrations; an upgrade may retain IDs from an older
    // build. Unregister stale/disabled files before admitting the new set.
    // One batch + readback, not one storage/browser roundtrip per site.
    function sync() {
      if (!available) return Promise.resolve(last);
      tail = tail.then(async () => {
        const off = offSites ? await offSites() : null;
        const isOff = async site => off ? off.has(site) : Boolean(standsDown && await standsDown(site));
        const want = new Map();
        for (const s of specs) {
          if (await isOff(s.site) || (s.alsoOff && await isOff(s.alsoOff))) continue;
          want.set(s.id, registration(s));
        }
        const current = (await S.getRegisteredContentScripts()).filter(r => managed(r.id));
        const byId = new Map(current.map(r => [r.id, r]));
        const remove = current.filter(r => !want.has(r.id) || !same(r, want.get(r.id))).map(r => r.id);
        if (remove.length) await S.unregisterContentScripts({ids: remove});
        const add = [...want.values()].filter(r => !same(byId.get(r.id), r));
        if (add.length) await S.registerContentScripts(add);
        if (add.length || remove.length) {
          const checked = (await S.getRegisteredContentScripts()).filter(r => managed(r.id));
          if (checked.length !== want.size || !checked.every(r => want.has(r.id) && same(r, want.get(r.id)))) {
            throw Error("Chrome did not confirm site scriptlet registrations.");
          }
        }
        last = {available: true, registered: want.size, off: specs.length - want.size};
        onResult(last);
        return last;
      }).catch(error => {
        last = {available: true, error: String(error && error.message || error)};
        onResult(last);
        return last;
      });
      return tail;
    }
    if (C.storage?.onChanged && keys.length) C.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && keys.some(k => k in changes)) sync();
    });
    return {sync, get status() { return last; }};
  }
  root.EGWorkerScriptlets = {create, SCRIPTLETS: BUILTIN};
  if (typeof module !== "undefined" && module.exports) module.exports = root.EGWorkerScriptlets;
})(typeof globalThis !== "undefined" ? globalThis : this);
