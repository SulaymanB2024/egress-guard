/* Bounce tracking: a site you were sent through on the way to another site may not keep the identifier it set.
 * Chrome's own bounce-tracking mitigation runs only when third-party cookies are blocked; this covers any redirector,
 * listed or not, with one rule: within one top-level navigation, the cookies a site newly set while it redirected you
 * on to a different site are removed when the navigation ends.
 * Not a bounce: a navigation you started yourself (typed, bookmarked: Chrome reports no initiator); a site redirecting
 * its own page (a login form posting back to itself); a redirect that stays on the hop's site. Cookies the browser
 * already sent to the hop are never removed, so sign-in sessions survive an SSO round trip. Payment, sign-in and
 * console hosts are exempt, and so are navigations started from a site that is Relaxed or paused.
 * Cost: three main-frame listeners and a few names per navigation; nothing per subresource. */
(function (root) {
  "use strict";
  const MAX_CHAINS = 64;           // navigations in flight; a lost completion event cannot grow this without bound
  const URLS = ["http://*/*", "https://*/*"];

  /** Cookie names in a Cookie request header. */
  function sentNames(headers) {
    const out = new Set();
    for (const h of headers || []) {
      if (String(h.name).toLowerCase() !== "cookie") continue;
      for (const part of String(h.value || "").split(";")) { const name = part.split("=")[0].trim(); if (name) out.add(name); }
    }
    return out;
  }
  /** Cookie names a response sets (one Set-Cookie header per cookie). */
  function setNames(headers) {
    const out = new Set();
    for (const h of headers || []) {
      if (String(h.name).toLowerCase() !== "set-cookie") continue;
      for (const line of String(h.value || "").split("\n")) { const name = line.split(";")[0].split("=")[0].trim(); if (name) out.add(name); }
    }
    return out;
  }

  /**
   * @param {object} deps chrome; hosts (core/hosts.js); exempt(host) -> true for payment, sign-in and console hosts;
   *   standsDown(site) -> true when the site you came from is Relaxed or paused.
   * @returns {{chains: Map}} the navigations in flight, for tests.
   */
  function create({chrome: C, hosts, exempt, standsDown = () => false}) {
    const W = C.webRequest;
    const chains = new Map();       // requestId -> Map(site -> {url, before: Set|null, set: Set, bounced})
    if (!W || !W.onSendHeaders || !W.onBeforeRedirect || !W.onCompleted || !C.cookies || !C.cookies.remove) return {chains};
    const filter = {urls: URLS, types: ["main_frame"]};
    const siteOf = (url) => { try { return hosts.siteOf(new URL(url).hostname); } catch { return null; } };
    const hop = (chain, url) => {
      const site = siteOf(url);
      if (!site) return null;
      if (!chain.has(site)) chain.set(site, {url, before: null, set: new Set(), bounced: false});
      return chain.get(site);
    };
    const chainOf = (id) => {
      if (!chains.has(id)) {
        if (chains.size >= MAX_CHAINS) chains.delete(chains.keys().next().value);
        chains.set(id, new Map());
      }
      return chains.get(id);
    };

    W.onSendHeaders.addListener((d) => {
      const entry = hop(chainOf(d.requestId), d.url);
      if (entry && entry.before === null) entry.before = sentNames(d.requestHeaders);
    }, filter, ["requestHeaders", "extraHeaders"]);

    W.onBeforeRedirect.addListener((d) => {
      const chain = chains.get(d.requestId), entry = chain && hop(chain, d.url);
      if (!entry) return;
      for (const name of setNames(d.responseHeaders)) entry.set.add(name);
      const from = d.initiator ? siteOf(d.initiator) : null, here = siteOf(d.url), next = siteOf(d.redirectUrl);
      if (from && from !== here && next && next !== here && !exempt(new URL(d.url).hostname) && !standsDown(from)) entry.bounced = true;
    }, filter, ["responseHeaders", "extraHeaders"]);

    const finish = (d) => {
      const chain = chains.get(d.requestId);
      chains.delete(d.requestId);
      if (!chain) return;
      for (const entry of chain.values()) {
        if (!entry.bounced) continue;
        for (const name of entry.set) if (!(entry.before && entry.before.has(name))) C.cookies.remove({url: entry.url, name}).catch(() => {});
      }
    };
    W.onCompleted.addListener(finish, filter);
    if (W.onErrorOccurred) W.onErrorOccurred.addListener(finish, filter);
    return {chains};
  }

  root.EGWorkerBounce = Object.freeze({MAX_CHAINS, sentNames, setNames, create});
})(globalThis);
