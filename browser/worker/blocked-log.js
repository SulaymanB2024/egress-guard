/* What was blocked on each tab, for the popup.
 * Unpacked builds learn of every match from worker/match-log.js and keep one log per tab: host, path, request type and
 * list, counted, at most 100 entries, mirrored to storage.session so a stopped worker keeps it. Packed builds cannot
 * ask Chrome which rule matched; the popup then points to the toolbar count. A navigation starts a new log, except the tracker or
 * redirector that led to it, which is carried into the page it opened.
 * This module owns the log:<tabId> and nav:<tabId> session keys, the carried navigation, and the size limits. */
(function (root) {
  "use strict";
  const MAX_ITEMS = 100;
  const MAX_PATH = 256;             // characters of a blocked request's path kept in the log
  const CARRY_MS = 15000;           // a navigation-level match older than this is not carried into the page

  /**
   * @param {object} deps chrome; hosts (core/hosts.js); dnr (core/dnr.js); ownUrl, this extension's fixed-id origin;
   *   visible, whether matches can be seen at all (worker/match-log.js `available`).
   */
  function create({chrome: C, hosts, dnr, ownUrl, visible}) {
    const logs = new Map();           // tabId -> Promise<{items: [...]}>
    const carried = new Map();        // tabId -> {at, item}: the navigation-level match that led to this page load
    let flushTimer = null;

    function log(tabId) {
      // Cache the promise, not the value, so concurrent matches for one tab share a single log.
      if (!logs.has(tabId)) logs.set(tabId, C.storage.session.get(`log:${tabId}`).then((r) => r[`log:${tabId}`] || {items: []}, () => ({items: []})));
      return logs.get(tabId);
    }
    function flushSoon() {
      if (flushTimer) return;
      flushTimer = setTimeout(async () => {
        flushTimer = null;
        const data = {};
        for (const [tabId, entry] of logs) data[`log:${tabId}`] = await entry;
        C.storage.session.set(data).catch(() => {});
      }, 200);
    }

    /** One matched request that `source` says was blocked by a list. */
    async function record(request, source) {
      let parsed;
      try { parsed = new URL(request.url); } catch { return; }
      const host = hosts.normalizeHost(parsed.hostname);
      if (!host) return;
      const type = request.type === "main_frame" ? "main_frame" : (dnr.CHROME_TO_CORE[request.type] || "other");
      const entry = await log(request.tabId);
      const path = (parsed.pathname || "/").slice(0, MAX_PATH);
      const prior = entry.items.find((x) => x.host === host && x.path === path && x.type === type && x.list === source.list);
      if (prior) prior.count++;
      else if (entry.items.length < MAX_ITEMS) entry.items.push({host, path, type, list: source.list, ruleId: source.ruleId || null, count: 1});
      // An unwrapped link is matched on the navigation that the page load then resets; carry it into the new log.
      if (type === "main_frame") carried.set(request.tabId, {at: Date.now(), item: {host, path, type, list: source.list, ruleId: null, count: 1}});
      flushSoon();
    }

    /** A navigation-level stop shown on one of the extension's own pages, carried into the page it opens. */
    function carry(tabId, item) {
      carried.set(tabId, {at: Date.now(), item: {...item, path: String(item.path || "/").slice(0, MAX_PATH)}});
    }

    /** A tab started loading `url`: a new log, holding only a recent carried navigation. */
    async function reset(tabId, url) {
      const carry = carried.get(tabId);
      // The unwrap page itself is a stop on the way: the match is carried on to the page it opens.
      if (!(typeof url === "string" && url.startsWith(ownUrl))) carried.delete(tabId);
      const keep = carry && Date.now() - carry.at < CARRY_MS ? [carry.item] : [];
      logs.set(tabId, Promise.resolve({items: keep}));
      await C.storage.session.remove(`log:${tabId}`);
      await C.storage.session.set({[`nav:${tabId}`]: Date.now()});
    }

    /**
     * What the popup can honestly show about blocked requests on a tab:
     *   "debug"  (unpacked builds) every blocked endpoint;
     *   "badge"  (packed builds) the toolbar badge only.
     */
    async function report(tabId) {
      if (!visible) return {feedback: "badge", blocked: []};
      return {feedback: "debug", blocked: Number.isInteger(tabId) ? (await log(tabId)).items.map((x) => ({...x})) : []};
    }

    /** A closed tab: drop its log at once, then its stored copy. */
    function forget(tabId) {
      logs.delete(tabId); carried.delete(tabId);
      return C.storage.session.remove([`log:${tabId}`, `nav:${tabId}`]).catch(() => {});
    }

    return {record, carry, reset, report, forget, log};
  }

  root.EGWorkerBlockedLog = Object.freeze({MAX_ITEMS, MAX_PATH, create});
})(globalThis);
