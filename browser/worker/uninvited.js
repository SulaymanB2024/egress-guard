/* The rule that closes full-page boxes (core/uninvited.js, page-uninvited.js) is loaded only while its setting is on
 * (storage.local egressGuardUninvited {on, sites}). Off, pages load none of it.
 *
 * Chrome keeps the registration across browser restarts, so a restored tab has the rule before this worker runs. An
 * extension update clears it, and the worker's next start puts it back. Tabs already open when the rule is registered
 * get it once; switched off, the copies already in pages stop by themselves (they watch the same setting). */
(function (root) {
  "use strict";
  const KEY = "egressGuardUninvited", ID = "eg-uninvited";
  const FILES = Object.freeze(["core/uninvited.js", "page-uninvited.js"]), MATCHES = Object.freeze(["http://*/*", "https://*/*"]);
  const registration = () => ({id: ID, js: [...FILES], matches: [...MATCHES], runAt: "document_start", world: "ISOLATED", allFrames: false, persistAcrossSessions: true});
  const list = (value) => JSON.stringify([...(value || [])].sort());
  /** The same reading as EGUninvited.settings: only a saved `on: true` turns the rule on. */
  const wanted = (raw) => Boolean(raw && raw.on === true);
  /** Runs in the page: is a copy that can still reach this extension already there? */
  const present = () => Boolean(globalThis.__EGUninvited && globalThis.__EGUninvited.live());

  function create({chrome: C}) {
    const S = C.scripting;
    const available = Boolean(S && S.registerContentScripts && S.getRegisteredContentScripts && S.unregisterContentScripts && S.executeScript);
    let tail = Promise.resolve(), opened = Promise.resolve();

    /** Tabs that were open before the registration. A tab that refuses, or sleeps, never holds up the setting. */
    async function reachOpenTabs() {
      const tabs = await C.tabs.query({url: [...MATCHES]});
      await Promise.allSettled(tabs.filter((tab) => Number.isInteger(tab.id) && tab.id >= 0 && !tab.discarded).map(async ({id: tabId}) => {
        const [found] = await S.executeScript({target: {tabId}, func: present, injectImmediately: true});
        if (!found || !found.result) await S.executeScript({target: {tabId}, files: [...FILES], injectImmediately: true});
      }));
    }

    /** Make Chrome's registration match the saved setting. Serialized; touches only its own id; never throws. */
    function sync() {
      if (!available) return Promise.resolve({available: false});
      tail = tail.then(async () => {
        const want = wanted((await C.storage.local.get(KEY))[KEY]);
        const [current] = await S.getRegisteredContentScripts({ids: [ID]});
        const same = current && current.runAt === "document_start" && current.world !== "MAIN" && !current.allFrames &&
          JSON.stringify(current.js) === JSON.stringify(FILES) && list(current.matches) === list(MATCHES);
        if (current && (!want || !same)) await S.unregisterContentScripts({ids: [ID]});
        if (want && !same) {
          await S.registerContentScripts([registration()]);
          opened = reachOpenTabs().catch(() => {});
        }
        return {state: want ? "on" : "off"};
      }).catch((error) => ({error: String(error && error.message || error)}));
      return tail;
    }

    // Registered while the worker script is evaluated, so the switch wakes a sleeping worker. Putting a site on the
    // leave-alone list writes the same key; sync then finds nothing to change.
    if (C.storage && C.storage.onChanged) C.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && KEY in changes) sync();
    });
    return {sync, opened: () => opened};
  }

  root.EGWorkerUninvited = {create, wanted, KEY, ID, FILES};
  if (typeof module !== "undefined" && module.exports) module.exports = root.EGWorkerUninvited;
})(typeof globalThis !== "undefined" ? globalThis : this);
