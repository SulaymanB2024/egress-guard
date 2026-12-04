/* Page scripts for one site only, registered with chrome.scripting so that no other site loads them and they stand down
 * where protection does: a site switched to Relaxed, a paused site, or a site where the scriptlet was eased after it
 * broke a page (worker/easing.js). Each runs in the page's MAIN world at document_start, in every frame of that site.
 *
 *   eg-youtube  page-youtube.js  YouTube's video, feed and search ads, removed from the data the player and feed read.
 *
 * The registration is re-checked when the worker starts and whenever the saved modes, pauses or easings change. */
(function (root) {
  "use strict";
  const SCRIPTLETS = Object.freeze([
    Object.freeze({id: "eg-youtube", site: "youtube.com", file: "page-youtube.js",
      matches: Object.freeze(["https://www.youtube.com/*", "https://m.youtube.com/*", "https://music.youtube.com/*",
        "https://www.youtube-nocookie.com/*"])}),
  ]);

  /**
   * @param {object} deps chrome; standsDown(site) -> true where the scriptlet must not run (Relaxed, paused, eased);
   *   keys: storage keys whose change may change standsDown.
   */
  function create({chrome: C, standsDown, keys = []}) {
    const S = C.scripting;
    let tail = Promise.resolve();
    const available = Boolean(S && S.registerContentScripts && S.getRegisteredContentScripts && S.unregisterContentScripts);

    function registration(s) {
      return {id: s.id, js: [s.file], matches: [...s.matches], runAt: "document_start", world: "MAIN", allFrames: true,
        matchOriginAsFallback: false, persistAcrossSessions: true};
    }

    /** Make Chrome's registrations match what each scriptlet's site allows now. Serialized; never throws. */
    function sync() {
      if (!available) return Promise.resolve({available: false});
      tail = tail.then(async () => {
        const have = new Map((await S.getRegisteredContentScripts({ids: SCRIPTLETS.map((s) => s.id)})).map((r) => [r.id, r]));
        const state = {};
        for (const s of SCRIPTLETS) {
          const want = !(await standsDown(s.site));
          const current = have.get(s.id);
          const same = current && current.world === "MAIN" && current.runAt === "document_start" && current.allFrames === true &&
            JSON.stringify(current.js) === JSON.stringify([s.file]) && JSON.stringify([...current.matches].sort()) === JSON.stringify([...s.matches].sort());
          if (current && (!want || !same)) await S.unregisterContentScripts({ids: [s.id]});
          if (want && !same) await S.registerContentScripts([registration(s)]);
          state[s.id] = want ? "on" : "off";
        }
        return state;
      }).catch((error) => ({error: String(error && error.message || error)}));
      return tail;
    }

    if (C.storage && C.storage.onChanged && keys.length) {
      C.storage.onChanged.addListener((changes, area) => {
        if (area === "local" && keys.some((k) => k in changes)) sync();
      });
    }
    return {sync, SCRIPTLETS};
  }

  root.EGWorkerScriptlets = {create, SCRIPTLETS};
  if (typeof module !== "undefined" && module.exports) module.exports = root.EGWorkerScriptlets;
})(typeof globalThis !== "undefined" ? globalThis : this);
