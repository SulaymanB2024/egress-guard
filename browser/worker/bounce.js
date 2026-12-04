/* A redirector may not keep cookies newly introduced during a cross-site bounce. Sign-in/payment exemptions,
 * typed navigations, same-site redirects and Relaxed/paused source sites retain their cookies. Snapshot each site's
 * jar before its first outgoing request, then match accepted Set-Cookie identities across every subdomain hop.
 * Cookie identity includes its store, name, domain, path and partition; a same-name session elsewhere is not an ID
 * minted by this navigation. No cookie values or navigation state are persisted. */
(function (root) {
  "use strict";
  const MAX_CHAINS = 64;
  const URLS = ["http://*/*", "https://*/*"];

  function sentNames(headers) {
    const out = new Set();
    for (const h of headers || []) {
      if (String(h.name).toLowerCase() !== "cookie") continue;
      for (const part of String(h.value || "").split(";")) { const name = part.split("=")[0].trim(); if (name) out.add(name); }
    }
    return out;
  }
  function setNames(headers) {
    const out = new Set();
    for (const h of headers || []) {
      if (String(h.name).toLowerCase() !== "set-cookie") continue;
      for (const line of String(h.value || "").split("\n")) { const name = line.split(";")[0].split("=")[0].trim(); if (name) out.add(name); }
    }
    return out;
  }
  function cookieKey(c) {
    const p = c.partitionKey;
    return JSON.stringify([c.storeId || "", c.name, String(c.domain).toLowerCase(), c.path,
      p ? [p.topLevelSite || "", p.hasCrossSiteAncestor === true] : null]);
  }
  function setCookies(headers, url, site) {
    const u = new URL(url), out = [];
    for (const h of headers || []) {
      if (String(h.name).toLowerCase() !== "set-cookie") continue;
      for (const line of String(h.value || "").split("\n")) {
        const parts = line.split(";"), first = parts.shift(), eq = first.indexOf("=");
        if (eq < 1) continue;
        const name = first.slice(0, eq).trim();
        if (!name || /[\s\x00-\x1f\x7f]/.test(name)) continue;
        const attrs = new Map(parts.map((part) => { const i = part.indexOf("="); return i < 0 ? [part.trim().toLowerCase(), ""] : [part.slice(0, i).trim().toLowerCase(), part.slice(i + 1).trim()]; }));
        const domain = attrs.has("domain") ? attrs.get("domain").replace(/^\.+/, "").toLowerCase() : u.hostname;
        if (!domain || !(u.hostname === domain || u.hostname.endsWith(`.${domain}`))) continue;
        const defaultPath = u.pathname.slice(0, u.pathname.lastIndexOf("/")) || "/";
        out.push({name, value: first.slice(eq + 1).trim(), domain: attrs.has("domain") ? `.${domain}` : domain,
          path: (attrs.get("path") || "").startsWith("/") ? attrs.get("path") : defaultPath,
          partition: attrs.has("partitioned") ? `${u.protocol}//${site}` : null});
      }
    }
    return out;
  }
  function matchesSet(c, s) {
    return c.name === s.name && String(c.domain).toLowerCase() === s.domain && c.path === s.path && c.value === s.value &&
      (s.partition ? c.partitionKey?.topLevelSite === s.partition && c.partitionKey.hasCrossSiteAncestor !== true : !c.partitionKey);
  }
  // cookies.remove(url, name) picks one matching cookie: it cannot distinguish a host-only cookie from a domain
  // cookie at the same path. Expiring the exact domain/path/partition identity avoids deleting a same-name session.
  function expireDetails(c) {
    return {url: `${c.secure ? "https" : "http"}://${String(c.domain).replace(/^\./, "")}${c.path}`,
      name: c.name, value: "", path: c.path, ...(c.hostOnly ? {} : {domain: c.domain}),
      secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite, storeId: c.storeId, expirationDate: 1,
      ...(c.partitionKey ? {partitionKey: c.partitionKey} : {})};
  }

  function create({chrome: C, hosts, exempt, standsDown = () => false}) {
    const W = C.webRequest, chains = new Map(), pending = new Set();
    if (!W?.onSendHeaders || !W.onBeforeRedirect || !W.onCompleted || !C.cookies?.getAll || !C.cookies.set) return {chains, pending};
    const filter = {urls: URLS, types: ["main_frame"]};
    const siteOf = (url) => { try { return hosts.siteOf(new URL(url).hostname); } catch { return null; } };
    const readJar = async (site) => {
      const [plain, partitioned] = await Promise.allSettled([
        C.cookies.getAll({domain: site}), C.cookies.getAll({domain: site, partitionKey: {}})]);
      if (plain.status !== "fulfilled" || partitioned.status !== "fulfilled") return null;
      return new Map([...plain.value, ...partitioned.value].map((c) => [cookieKey(c), c]));
    };
    const hop = (chain, url) => {
      const site = siteOf(url);
      if (!site) return null;
      if (!chain.has(site)) chain.set(site, {site, before: readJar(site), set: [], created: new Set(), existing: new Set(), bounced: false});
      return chain.get(site);
    };
    const chainOf = (id) => {
      if (!chains.has(id)) {
        if (chains.size >= MAX_CHAINS) chains.delete(chains.keys().next().value);
        chains.set(id, new Map());
      }
      return chains.get(id);
    };
    // A fast response can race the asynchronous jar snapshot. Actual overwrite events identify old sessions; actual
    // insertions identify cookies introduced after the snapshot began, even if its read completes after Set-Cookie.
    if (C.cookies.onChanged) C.cookies.onChanged.addListener(({cookie, removed, cause}) => {
      const site = hosts.siteOf(String(cookie.domain).replace(/^\./, "")), key = cookieKey(cookie);
      for (const chain of chains.values()) {
        const entry = chain.get(site);
        if (!entry) continue;
        if (removed && cause === "overwrite" && !entry.created.has(key)) entry.existing.add(key);
        else if (!removed && !entry.existing.has(key)) entry.created.add(key);
      }
    });
    W.onSendHeaders.addListener((d) => { hop(chainOf(d.requestId), d.url); }, filter, ["requestHeaders", "extraHeaders"]);
    W.onBeforeRedirect.addListener((d) => {
      const chain = chains.get(d.requestId), entry = chain && hop(chain, d.url);
      if (!entry) return;
      // Keep the actual response host/path for every hop, including a second subdomain of the same site.
      entry.set.push(...setCookies(d.responseHeaders, d.url, entry.site));
      const from = d.initiator ? siteOf(d.initiator) : null, here = entry.site, next = siteOf(d.redirectUrl);
      if (from && from !== here && next && next !== here && !exempt(new URL(d.url).hostname) && !standsDown(from)) entry.bounced = true;
    }, filter, ["responseHeaders", "extraHeaders"]);
    const finish = (d) => {
      const chain = chains.get(d.requestId);
      if (!chain || chain.finished) return;
      chain.finished = true;
      const task = (async () => {
        for (const entry of chain.values()) {
          if (!entry.bounced || !entry.set.length) continue;
          const before = await entry.before, after = await readJar(entry.site);
          if (!before || !after) continue;
          for (const [key, c] of after) {
            if (entry.existing.has(key) || (before.has(key) && !entry.created.has(key))) continue;
            if (entry.set.some((s) => matchesSet(c, s))) await C.cookies.set(expireDetails(c)).catch(() => {});
          }
        }
      })().finally(() => { chains.delete(d.requestId); pending.delete(task); });
      pending.add(task);
      task.catch(() => {});
    };
    W.onCompleted.addListener(finish, filter);
    if (W.onErrorOccurred) W.onErrorOccurred.addListener(finish, filter);
    return {chains, pending};
  }
  root.EGWorkerBounce = Object.freeze({MAX_CHAINS, sentNames, setNames, cookieKey, setCookies, matchesSet, expireDetails, create});
})(globalThis);
