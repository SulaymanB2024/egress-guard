/* Which rule stopped a request, without the "declarativeNetRequestFeedback" permission.
 * webRequest (read-only) reports a blocked request as net::ERR_BLOCKED_BY_CLIENT and a rule's redirect as an internal
 * redirect, but not the rule. declarativeNetRequest.testMatchOutcome names the rule for the same request details, and
 * needs no permission beyond declarativeNetRequest. Chrome offers it to unpacked builds only, as it did
 * onRuleMatchedDebug; without it nothing is reported here and the popup falls back to the toolbar count.
 * Not reported: rules that only change headers (none of them blocked anything), and the few that block on a reply's
 * header (core/dnr.js, EasyList), which still block but which testMatchOutcome cannot be asked about: Chrome 159 rejects
 * header values containing "/". An address cleaned by two rules in a row is one redirect here, so it counts once. */
(function (root) {
  "use strict";
  const URLS = ["http://*/*", "https://*/*", "ws://*/*", "wss://*/*"];
  const MAX_PENDING = 500;            // answers kept for a second reader of the same request
  const MAX_REPEATS = 500, REPEAT_MS = 5000;   // a page can retry one blocked address thousands of times: ask Chrome once
  const BLOCKED = "net::ERR_BLOCKED_BY_CLIENT";

  /** @param {object} deps chrome; onMatched({request, rule, gone}) -> Promise<string|null>, the list that
   *  blocked it. `gone`: the tab has since opened another page, so the match is not about what it shows now. */
  function create({chrome: C, onMatched}) {
    const D = C.declarativeNetRequest, W = C.webRequest;
    const available = Boolean(D && D.testMatchOutcome && W && W.onErrorOccurred && W.onBeforeRedirect);
    const tops = new Map();           // tabId -> address of the page now shown, for rules scoped to a top-level site
    const answers = new Map();        // requestId -> Promise<string|null>

    const visits = new Map();         // tabId -> pages opened in it so far
    const recent = new Map();         // request details -> {at, rules: Promise<object[]>}

    async function topOf(d) {
      if (d.type === "main_frame") return null;
      if (!tops.has(d.tabId) && C.tabs && C.tabs.get) {       // the worker started after the page did
        const tab = await C.tabs.get(d.tabId).catch(() => null);
        if (!tops.has(d.tabId) && tab) tops.set(d.tabId, tab.url);
      }
      return tops.get(d.tabId);
    }
    async function ask(d) {
      const web = (value) => typeof value === "string" && /^https?:/.test(value);
      const topUrl = await topOf(d);
      const {matchedRules = []} = await D.testMatchOutcome({url: d.url, type: d.type, tabId: d.tabId,
        ...(web(d.initiator) ? {initiator: d.initiator} : {}), ...(web(topUrl) ? {topUrl} : {}),
        ...(typeof d.method === "string" && /^https?:/.test(d.url) ? {method: d.method.toLowerCase()} : {})});
      return matchedRules;
    }
    function rulesFor(d, visit) {
      const key = JSON.stringify([d.tabId, visit, d.type, d.method, d.initiator, d.url]), known = recent.get(key), now = Date.now();
      if (known && now - known.at < REPEAT_MS) return known.rules;
      const rules = ask(d);
      recent.delete(key);
      if (recent.size >= MAX_REPEATS) recent.delete(recent.keys().next().value);
      recent.set(key, {at: now, rules});
      return rules;
    }
    async function lookup(d) {
      const visit = visits.get(d.tabId) || 0;
      const rules = await rulesFor(d, visit);
      let list = null;
      for (const rule of rules) {
        const gone = d.type !== "main_frame" && (visits.get(d.tabId) || 0) !== visit;
        list = await onMatched({request: d, rule, gone}) || list;
      }
      return list;
    }
    const report = (d) => available && Number.isInteger(d.tabId) && d.tabId >= 0 ? lookup(d).catch(() => null) : Promise.resolve(null);
    /** The list that blocked the request in this onErrorOccurred event; each request is looked up and logged once. */
    function listFor(d) {
      if (d.error !== BLOCKED) return Promise.resolve(null);
      if (!answers.has(d.requestId)) {
        if (answers.size >= MAX_PENDING) answers.delete(answers.keys().next().value);
        answers.set(d.requestId, report(d));
      }
      return answers.get(d.requestId);
    }
    /** A rule's redirect: to one of the extension's own files, or Chrome's 307 "Internal Redirect" to a changed address. */
    function ruleRedirect(d) {
      if (typeof d.redirectUrl !== "string") return false;
      if (d.redirectUrl.startsWith("chrome-extension://")) return true;
      if (d.statusCode !== 307 || !/internal redirect/i.test(d.statusLine || "")) return false;
      return d.redirectUrl.replace(/^https:/, "http:") !== d.url.replace(/^https:/, "http:");   // HTTPS upgrades are Chrome's own
    }

    if (available) {
      W.onErrorOccurred.addListener((d) => listFor(d).then(() => {}), {urls: URLS});
      // Not kept as an answer: the same request goes on, and may still be blocked at its new address.
      W.onBeforeRedirect.addListener((d) => (ruleRedirect(d) ? report(d) : Promise.resolve()).then(() => {}), {urls: URLS});
      if (C.webNavigation && C.webNavigation.onCommitted) C.webNavigation.onCommitted.addListener((d) => {
        if (d.frameId !== 0) return;
        tops.set(d.tabId, d.url);
        visits.set(d.tabId, (visits.get(d.tabId) || 0) + 1);
      });
      if (C.tabs && C.tabs.onRemoved) C.tabs.onRemoved.addListener((tabId) => { tops.delete(tabId); visits.delete(tabId); });
    }
    return {available, listFor};
  }

  root.EGWorkerMatchLog = Object.freeze({create});
})(globalThis);
