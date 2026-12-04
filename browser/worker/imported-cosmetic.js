/* Imported cosmetic rules scoped to named sites (about 9,800) stay in the worker. A page gets its own site's rules with
 * the reply to "page-rules" instead of compiling all of them at document_start; the page keeps the generic rules and
 * the exceptions, which apply everywhere. The data file is read once per worker start, when the first page asks. */
(function (root) {
  "use strict";
  const FILE = "core/cosmetic-scoped.json";
  const MAX_HOSTS = 64;

  /** @param {object} deps chrome; cosmetic (core/cosmetic.js); fetch, for tests. */
  function create({chrome: C, cosmetic, fetch: get = null}) {
    let data = null;
    const byHost = new Map();
    function load() {
      if (!data) data = Promise.resolve().then(() => get ? get(C.runtime.getURL(FILE)) : root.fetch(C.runtime.getURL(FILE)))
        .then((r) => r.json()).catch(() => null);
      return data;
    }
    /** This host's scoped rules before page exceptions (cosmetic.hostScopedRules), or null if the data is unreadable. */
    async function forHost(host) {
      if (!host || !cosmetic) return null;
      if (byHost.has(host)) { const hit = byHost.get(host); byHost.delete(host); byHost.set(host, hit); return hit; }
      const d = await load();
      if (!d) { data = null; return null; }
      const rules = cosmetic.hostScopedRules(host, d);
      byHost.set(host, rules);
      if (byHost.size > MAX_HOSTS) byHost.delete(byHost.keys().next().value);
      return rules;
    }
    return Object.freeze({forHost});
  }

  root.EGWorkerImportedCosmetic = Object.freeze({FILE, MAX_HOSTS, create});
})(globalThis);
