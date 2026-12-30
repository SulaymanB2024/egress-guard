// Real sites: what a page attempts, what the companion blocks and what reaches the network, in plain Chrome and with
// the companion, on the sample in lab/data/real-sites.json. Chrome runs headless as itself (its own user agent, no
// automation hiding): a site that refuses it is recorded as refused, never worked around. This Mac's DNS filter and
// proxy stay in front of Chrome; what they stop is counted apart from what the companion blocks.
//
// collect: loadRealSite (Chrome over CDP). score: realSummary (pure). Records keep host names, counts, the names of
// the parameters, cookies and body keys that carried an identifier, the request's type and its path with the variable
// segments starred out; never query, cookie or body values.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import dns from "node:dns/promises";
import {createRequire} from "node:module";
import {launch, sleep, stockProfile, removeProfile} from "../../tests/browser/support/cdp.mjs";
import {setUpCompanion} from "./browser.mjs";
import {constantValue} from "./identify.mjs";
import {layerState, layersOf} from "./layers.mjs";
import {prove} from "./differential.mjs";

const require = createRequire(import.meta.url);
const {siteOf} = require("../../browser/core/hosts.js");
const {identifies, cookieIdentifies, identifierLike, NEVER_LEARN} = require("../../browser/core/learner.js");

// The study counts a value that either the companion's learned detector or its hand rules call an identifier: the
// strictest reading, so a count of zero does not depend on what one of them misses.
const idAt = (value, name, surface) => identifies(value, name, surface) || identifies(value, name, surface, null);
/** Names, never values, of the query parameters carrying an identifier, leaving out the values everyone sends alike
 *  (identify.mjs). */
export function queryNames(url, type = null) {
  try {
    const parsed = new URL(url), context = {host: parsed.hostname, path: parsed.pathname, type};
    return [...new Set([...parsed.searchParams].slice(0, 100).filter(([n, v]) => idAt(v, n, "query") && !constantValue(n, v, context)).map(([n]) => n))];
  } catch { return []; }
}
/** Names, never values, of the cookies in a Cookie header that the companion judges identifying. */
export function cookieNames(header) {
  return [...new Set(String(header || "").split(";").slice(0, 64).map((pair) => pair.trim())
    .filter((pair) => pair.indexOf("=") > 0 && cookieIdentifies(pair)).map((pair) => pair.slice(0, pair.indexOf("="))))];
}
// Bodies up to this size are read, and at most this many identifier keys kept per body.
const BODY_LIMIT = 65536, BODY_NAMES = 12;
/** Key paths, never values, of the identifier-like values in a request body (JSON, one JSON value per line, nested JSON
 *  strings, or form fields), judged like query values. A key that is itself identifier-like is starred. Compressed,
 *  encoded and multipart bodies are not read. */
export function bodyNames(body, context = {}) {
  if (typeof body !== "string" || !body || body.length > BODY_LIMIT) return [];
  const out = new Set();
  const label = (key) => key.length > 40 || identifierLike(key) ? "*" : key;
  const walk = (value, path, key, depth) => {
    if (depth > 6 || out.size >= BODY_NAMES) return;
    if (typeof value === "string") {
      if (/^\s*[[{]/.test(value)) { try { walk(JSON.parse(value), path, key, depth + 1); return; } catch {} }
      if (idAt(value.slice(0, 401), key || "text", "body") && !constantValue(path || key, value, context)) out.add(path || "(whole)");
    } else if (Array.isArray(value)) value.slice(0, 50).forEach((v) => walk(v, `${path}[]`, key, depth + 1));
    else if (value && typeof value === "object") for (const [k, v] of Object.entries(value).slice(0, 100)) walk(v, path ? `${path}.${label(k)}` : label(k), k, depth + 1);
  };
  const json = (text) => { try { return {value: JSON.parse(text)}; } catch { return null; } };
  const whole = json(body);
  if (whole) walk(whole.value, "", "", 0);
  else if (json(body.split("\n", 1)[0])) for (const line of body.split("\n").slice(0, 100)) { const l = json(line); if (l) walk(l.value, "", "", 0); }
  else if (/^[^=&{}<>\s]{1,100}=/.test(body)) { try { for (const [k, v] of [...new URLSearchParams(body)].slice(0, 100)) walk(v, label(k), k, 1); } catch {} }
  return [...out];
}
// At most this many distinct identifier names, and distinct identifier-carrying requests, are kept per host.
const MAX_NAMES = 12, MAX_SAMPLES = 48;

/** A request path with the segments that vary by visit or item (long, numeric or mixed) starred out. */
export function redactPath(url) {
  let path;
  try { path = new URL(url).pathname; } catch { return "/"; }
  const file = /\.(?:js|mjs|css|json|html|gif|png|jpe?g|webp|svg|woff2?|ico|php)$/i;
  return path.split("/").map((s) => s.length > 32 || /^\d{4,}$/.test(s) || (s.length >= 8 && /\d/.test(s) && /[A-Za-z]/.test(s) && !file.test(s)) ? "*" : s).join("/").slice(0, 120);
}

export const SAMPLE = new URL("../data/real-sites.json", import.meta.url);
// Failures that mean this Mac's DNS filter or proxy refused the request, not the site or the companion.
const NETWORK_FILTER = /NAME_NOT_RESOLVED|TUNNEL_CONNECTION_FAILED|PROXY|ADDRESS_INVALID|ADDRESS_UNREACHABLE|CONNECTION_REFUSED/;
const REFUSAL = /just a moment|access denied|attention required|are you a robot|captcha|verify you are (a )?human|request blocked|pardon our interruption|unusual traffic/i;

/** True for a request the extension blocked only after it was sent: a rule that waits for the response's headers. Chrome
 *  reports the same error as for a request never sent, but only a sent one has the network layer's send event
 *  (`sent`). Its receiver got the address, the cookies and the body. */
export const lateBlock = (r) => Boolean(r.sent && !r.responded && /BLOCKED_BY_CLIENT/.test(r.error || ""));

/** How a request ended: reached (a response came back, or it was sent before the extension blocked the response),
 *  extension, network (DNS or proxy filter), cancelled, failed, pending. */
export function outcome(r) {
  if (r.responded || lateBlock(r)) return "reached";
  if (!r.error) return "pending";
  if (/BLOCKED_BY_CLIENT/.test(r.error)) return "extension";
  if (NETWORK_FILTER.test(r.error)) return "network";
  if (/ABORTED/.test(r.error)) return "cancelled";
  return "failed";
}

/**
 * Requests grouped by host: {host: {party, third, attempted, reached, extension, network, cancelled, failed, pending,
 * id, idReached, idExtension, idNetwork, idNames, idRequests, types}}. A request carries an identifier when its address
 * holds an identifier-like query value, its body holds one (bodyNames) or it sent an identifying cookie (the
 * companion's own tests, browser/core/learner.js; values everyone sends alike are left out, identify.mjs). Names and
 * samples are kept for every such request the extension let go: one that reached a server, or that only this Mac's own
 * filter stopped. `idStages` counts them by the page of the visit that sent them.
 */
export function byHost(requests, pageParty) {
  // The page's own parties: the address asked for, and the one it was sent on to (independent.co.uk serves
  // the-independent.com).
  const own = new Set([pageParty].flat().filter(Boolean));
  const out = {};
  for (const r of requests) {
    let host;
    try { host = new URL(r.url).hostname.toLowerCase(); } catch { continue; }
    if (!/^https?:/.test(r.url)) continue;
    const party = siteOf(host) || host;
    const h = out[host] || (out[host] = {party, third: !own.has(party), attempted: 0, reached: 0, extension: 0, network: 0, cancelled: 0, failed: 0, pending: 0,
      late: 0, id: 0, idReached: 0, idExtension: 0, idNetwork: 0, idLate: 0, idNames: {}, idRequests: {}, types: {}});
    // r.cookie is the identifying cookies' names (older records and tests may give true).
    const cookies = Array.isArray(r.cookie) ? r.cookie.map((n) => `cookie ${n}`) : r.cookie ? ["cookie"] : [];
    let address = null;
    try { address = new URL(r.url).pathname; } catch {}
    const names = [...queryNames(r.url, r.type).map((n) => `query ${n}`), ...cookies, ...bodyNames(r.body, {path: address, type: r.type}).map((n) => `body ${n}`)];
    const end = outcome(r), id = names.length > 0;
    h.attempted++;
    h[end]++;
    if (lateBlock(r)) h.late++;
    h.types[r.type] = (h.types[r.type] || 0) + 1;
    if (id) { h.id++; if (end === "reached") h.idReached++; if (end === "extension") h.idExtension++; if (end === "network") h.idNetwork++; if (lateBlock(r)) h.idLate++; }
    if ((end !== "reached" && end !== "network") || !id) continue;
    if (r.stage) (h.idStages ||= {})[r.stage] = (h.idStages[r.stage] || 0) + 1;
    for (const n of names) if (n in h.idNames || Object.keys(h.idNames).length < MAX_NAMES) h.idNames[n] = (h.idNames[n] || 0) + 1;
    const sample = `${r.type} ${redactPath(r.url)} [${names.join(", ")}]`;
    if (sample in h.idRequests || Object.keys(h.idRequests).length < MAX_SAMPLES) h.idRequests[sample] = (h.idRequests[sample] || 0) + 1;
  }
  return out;
}

/**
 * What a visitor would find on the loaded page, as counts only (no text is kept): visible text and headings, links and
 * drawn images, the sign-in, cart or checkout and subscribe controls, whether something covers the middle of the window
 * and whether scrolling is locked. Walks open shadow roots. Compared between configurations to find breakage.
 */
export const PAGE_PROBE = `(() => {
  const all = [];
  const walk = (root) => { for (const e of root.querySelectorAll("*")) { all.push(e); if (e.shadowRoot) walk(e.shadowRoot); } };
  walk(document);
  const seen = (e) => { const r = e.getBoundingClientRect(); if (r.width < 1 || r.height < 1) return false; const s = getComputedStyle(e); return s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0"; };
  const controls = all.filter((e) => /^(A|BUTTON)$/.test(e.tagName) || e.getAttribute("role") === "button" || (e.tagName === "INPUT" && /submit|button/.test(e.type)));
  const label = (e) => [e.innerText || e.value || "", e.getAttribute("aria-label") || "", e.getAttribute("title") || "", e.getAttribute("data-testid") || ""].join(" ").slice(0, 120);
  const count = (re) => controls.filter((e) => re.test(label(e)) && seen(e)).length;
  const body = document.body;
  const middle = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
  let cover = false;
  for (let e = middle; e && e !== body && e !== document.documentElement; e = e.parentElement) {
    if (getComputedStyle(e).position === "fixed") { const r = e.getBoundingClientRect(); if (r.width * r.height > innerWidth * innerHeight * 0.5) cover = true; }
  }
  return {text: body ? body.innerText.length : 0, headings: all.filter((e) => /^H[1-3]$/.test(e.tagName) && seen(e)).length,
    links: all.filter((e) => e.tagName === "A" && e.href && seen(e)).length, images: all.filter((e) => e.tagName === "IMG" && e.naturalWidth > 40 && seen(e)).length,
    signIn: count(/\\b(sign|log)[ -]?(in|on)\\b|\\bmy account\\b/i), cart: count(/\\b(cart|bag|basket|checkout|check out)\\b/i), subscribe: count(/\\bsubscribe\\b/i),
    covered: cover, scrollLocked: [body, document.documentElement].some((e) => e && getComputedStyle(e).overflowY === "hidden")};
})()`;

/** Why a load measures nothing, or null. A page that never arrived (a network error, or a block of the page itself) must
 *  not count as a page with no third parties. */
export function refusal(main, title, href = "") {
  if (/^chrome-extension:/.test(href)) return "the companion showed its own page instead";
  if (!main) return "the page did not load";
  if (!main.responded) return `the page did not load (${main.error || "no answer in time"})`;
  if (main.status >= 400) return `HTTP ${main.status}`;
  return REFUSAL.test(title || "") ? "a bot challenge" : null;
}

// Pages that sign in, buy or hold legal text: not the content a visitor reads next, and not ours to press on.
const SKIP_INNER = /\/(?:log[-_]?in|log[-_]?out|sign[-_]?(?:in|up|out)|register|(?:my-?)?account|cart|checkout|bag|basket|privacy|terms|legal|cookies?|help|support|contact|subscri[\w-]*|unsubscribe|search|download|careers|jobs|advertise)(?:[\/.?]|$)/i;

/** Up to `n` inner pages of the same site from the home page's links: content-looking addresses first (deeper, with a
 *  worded or numbered last segment), from different sections where there are enough. */
export function pickInner(links, home, n = 2) {
  let base;
  try { base = new URL(home); } catch { return []; }
  const party = siteOf(base.hostname) || base.hostname, seen = new Set([base.pathname.replace(/\/$/, "")]), found = [];
  links.forEach((href, order) => {
    let u;
    try { u = new URL(href); } catch { return; }
    if (!/^https?:$/.test(u.protocol) || (siteOf(u.hostname) || u.hostname) !== party) return;
    u.hash = "";
    const path = u.pathname.replace(/\/$/, "");
    if (!path || seen.has(path) || SKIP_INNER.test(u.pathname) || /\.(?:pdf|zip|xml|rss|jpe?g|png|gif|mp4|mp3)$/i.test(path)) return;
    seen.add(path);
    const parts = path.split("/").filter(Boolean), last = parts.at(-1);
    found.push({href: u.href, first: parts[0], order, score: (parts.length >= 2 ? 2 : 0) + (/-.*-/.test(last) ? 2 : 0) + (/\d/.test(last) ? 1 : 0)});
  });
  found.sort((a, b) => b.score - a.score || a.order - b.order);
  const out = [];
  for (const c of found) if (out.length < n && !out.some((o) => o.first === c.first)) out.push(c);
  for (const c of found) if (out.length < n && !out.includes(c)) out.push(c);
  return out.map((c) => c.href);
}

// "theindependent.com" and "independent.co.uk" are one publisher's; "sleepfoundation.org" and the mattress shop its
// link ends up on are not, as far as an address can tell.
const label = (site) => String(site || "").split(".")[0].replace(/-/g, "");
/** Whether `site` (a registrable domain) is one of `own`, or carries the same name under another ending. */
export function sameOwner(site, own) {
  return own.some((o) => o === site || (label(o).length >= 5 && label(site).length >= 5 && (label(site).includes(label(o)) || label(o).includes(label(site)))));
}

const LINKS = `[...document.querySelectorAll("a[href]")].filter((a) => a.getBoundingClientRect().width > 0).slice(0, 800).map((a) => a.href)`;
// One screen down; true when there is no further to go.
const SCROLL = `(() => { const e = document.scrollingElement || document.documentElement; const before = e.scrollTop; window.scrollBy(0, Math.round(innerHeight * 0.9)); return e.scrollTop + innerHeight >= e.scrollHeight - 4 || e.scrollTop === before; })()`;
const SCROLL_STEPS = 14, SCROLL_MS = 350, QUIET_MS = 2000, QUIET_CAP = 12000, INNER_PAGES = 2;

/**
 * Visit `url` in a fresh profile and record every request the page and its frames and workers attempt. With `journey`,
 * the visit goes past a cold home page: the home page, scrolled to the bottom, two inner pages (`inner`, or picked from
 * the home page's links) scrolled the same way, then the home page again in the same profile, where an identifier set on
 * the first visit comes back. Each page waits for the network to go quiet. Without it, one load and `settleMs`.
 * Returns {chrome, status, finalHost, refused, loadMs, view, pages, inner, hosts, errors}, and with `raw` the requests
 * themselves (with methods and bodies), for looking into one party by hand (full addresses: never saved in a record).
 */
export async function loadRealSite({chrome, profile, url, extension = null, level = null, settleMs = 6000, timeout = 30000, shot = null, raw = false, journey = false, inner = null, differential = false, second = false}) {
  const before = await layerState();
  stockProfile(profile);
  const browser = launch({bin: chrome, profile, args: ["--window-size=1440,900", "--lang=en-US"], timeout: 30000});
  try {
    const {cdp, on, evaluate} = browser;
    const version = (await cdp("Browser.getVersion")).product;
    if (extension) await setUpCompanion(browser, extension, level, []);
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
    // requests: the latest hop of each request by session and id; hops: earlier hops of redirect chains.
    const sessions = new Set([page]), requests = new Map(), hops = [];
    const key = (session, id) => `${session}:${id}`;
    let loaded = false, stage = "home", last = Date.now();
    on("Target.attachedToTarget", async (p, parent) => {
      if (!sessions.has(parent)) return;
      sessions.add(p.sessionId);
      try {
        if (/^(iframe|worker|shared_worker)$/.test(p.targetInfo.type)) await cdp("Network.enable", {maxPostDataSize: BODY_LIMIT}, p.sessionId);
        if (p.targetInfo.type === "iframe") await cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, p.sessionId);
      } catch {}
      try { await cdp("Runtime.runIfWaitingForDebugger", {}, p.sessionId); } catch {}
    });
    on("Network.requestWillBeSent", (p, session) => {
      if (!sessions.has(session) || p.type === "Preflight") return;
      last = Date.now();
      const k = key(session, p.requestId), prior = requests.get(k);
      if (prior && !prior.pendingCookie && p.redirectResponse) {
        // A redirect: the hop before it reached a server, unless Chrome or an extension redirected internally (HSTS, a rule).
        const headers = p.redirectResponse.headers || {};
        const internal = p.redirectResponse.statusText === "Internal Redirect" || Object.keys(headers).some((h) => h.toLowerCase() === "non-authoritative-reason");
        if (!internal) hops.push({...prior, responded: true, status: p.redirectResponse.status});
      }
      // The send event of this hop may have come first: on its own, or while the hop before was still the latest.
      const early = prior?.pendingCookie ? prior : prior?.next;
      requests.set(k, {url: p.request.url, type: p.type || "Other", main: session === page && p.type === "Document" && p.frameId === targetId,
        cookie: early ? early.cookie : null, header: early?.header, sent: Boolean(early?.sent), responded: false, error: null, status: null,
        method: p.request.method, body: p.request.postData ?? null, stage: journey ? stage : undefined});
    });
    // Fired only for a request the network layer is sending, with the headers as sent.
    on("Network.requestWillBeSentExtraInfo", (p, session) => {
      const header = Object.entries(p.headers || {}).find(([name]) => name.toLowerCase() === "cookie")?.[1];
      const names = cookieNames(header), seen = {sent: true, cookie: names.length ? names : null, ...(differential && header ? {header} : {})};
      const r = requests.get(key(session, p.requestId));
      if (!r) requests.set(key(session, p.requestId), {pendingCookie: true, ...seen});
      else if (r.pendingCookie || !r.sent) Object.assign(r, {sent: true, cookie: seen.cookie ?? r.cookie, header: seen.header ?? r.header});
      else r.next = seen; // a second send under one id: the next hop of a redirect
    });
    on("Network.responseReceived", (p, session) => {
      const r = requests.get(key(session, p.requestId));
      if (r && !r.pendingCookie) { r.responded = true; r.status = p.response.status; }
    });
    on("Network.loadingFailed", (p, session) => {
      const r = requests.get(key(session, p.requestId));
      if (r && !r.pendingCookie && !r.responded) r.error = p.errorText || "failed";
    });
    on("Page.loadEventFired", (_, session) => { if (session === page) loaded = true; });
    let exceptions = 0;
    on("Runtime.exceptionThrown", (_, session) => { if (session === page) exceptions++; });
    await cdp("Network.enable", {maxPostDataSize: BODY_LIMIT}, page);
    await cdp("Page.enable", {}, page);
    await cdp("Runtime.enable", {}, page);
    await cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, page);

    const within = (promise, ms) => Promise.race([promise, sleep(ms).then(() => null)]).catch(() => null);
    // Quiet: no new request for QUIET_MS. A page that never stops asking is left after QUIET_CAP.
    const quiet = async () => { const from = Date.now(); while (Date.now() - from < QUIET_CAP && Date.now() - Math.max(last, from) < QUIET_MS) await sleep(200); };
    const scroll = async () => { for (let i = 0; i < SCROLL_STEPS; i++) { const end = await within(evaluate(page, SCROLL), 3000); await sleep(SCROLL_MS); if (end !== false) break; } };
    const visit = async (name, target) => {
      stage = name;
      loaded = false;
      const thrown = exceptions, started = Date.now();
      await cdp("Page.navigate", {url: target}, page).catch(() => {});
      while (!loaded && Date.now() - started < timeout) await sleep(100);
      const loadMs = loaded ? Date.now() - started : null;
      if (journey) await quiet(); else await sleep(settleMs);
      const where = await within(evaluate(page, "({title: document.title, href: location.href})"), 3000) || {};
      const main = [...requests.values()].filter((r) => r.main && (r.stage ?? "home") === (journey ? name : "home")).at(-1);
      const view = await within(evaluate(page, PAGE_PROBE), 8000);
      if (view) view.errors = exceptions - thrown;
      const out = {stage: name, path: redactPath(where.href || target), status: main?.status ?? null, loadMs, refused: refusal(main, where.title, where.href), view};
      return {out, main, href: where.href || main?.url || target};
    };
    const first = await visit("home", url);
    if (shot) {
      const got = await within(cdp("Page.captureScreenshot", {format: "jpeg", quality: 45, clip: {x: 0, y: 0, width: 1440, height: 900, scale: 0.5}}, page), 8000);
      if (got?.data) fs.writeFileSync(shot, Buffer.from(got.data, "base64"), {mode: 0o600});
    }
    const pages = [first.out];
    const hostOf = (href) => { try { return new URL(href).hostname; } catch { return null; } };
    const finalHost = hostOf(first.href);
    const own = [siteOf(new URL(url).hostname), first.out.refused ? null : siteOf(finalHost || "")].filter(Boolean);
    // Inner "pages" that turn out to be a link out of the site (an affiliate link): not this site's page, so nothing
    // they loaded is counted, and the next candidate takes their place.
    const left = new Set();
    let chosen = inner;
    if (journey && !first.out.refused) {
      const candidates = chosen?.length ? chosen : pickInner(await within(evaluate(page, LINKS), 5000) || [], first.href, INNER_PAGES * 3);
      await scroll();
      await quiet();
      chosen = [];
      for (const [i, target] of candidates.entries()) {
        if (chosen.length >= INNER_PAGES) break;
        const name = `inner${i + 1}`, seen = await visit(name, target);
        const landed = hostOf(seen.href);
        if (landed && !sameOwner(siteOf(landed) || landed, own)) { left.add(name); continue; }
        chosen.push(target);
        pages.push(seen.out);
        await scroll();
        await quiet();
      }
      pages.push((await visit("revisit", url)).out);
      await scroll();
      await quiet();
    }
    // A request whose ExtraInfo came first and whose request never followed carries nothing to count.
    const latest = [...requests.values()].filter((r) => !r.pendingCookie), list = [...latest, ...hops].filter((r) => !left.has(r.stage));
    const errors = {};
    for (const r of list) if (r.error) errors[r.error] = (errors[r.error] || 0) + 1;
    const hosts = byHost(list, own);
    const proof = differential && !second && journey && !first.out.refused ? await secondBrowser({chrome, url, extension, level, settleMs, timeout, inner: chosen}, list, hosts) : null;
    return {chrome: version, status: first.out.status, finalHost, refused: first.out.refused, loadMs: first.out.loadMs, view: first.out.view,
      ...(journey ? {pages, inner: chosen || []} : {}), hosts, errors, layers: before, ...(proof ? {proof} : {}), ...(raw ? {requests: list} : {})};
  } finally {
    await browser.close();
  }
}

/** The same visit in a second throwaway profile, and what it proves about the first (differential.mjs): each host of
 *  `hosts` gets its `proof`. Returns "compared", or why there was nothing to compare with. */
async function secondBrowser(options, first, hosts) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "egress-proof-"));
  try {
    const other = await loadRealSite({...options, profile, journey: true, differential: true, raw: true, second: true});
    if (other.refused) return `the second browser was refused (${other.refused})`;
    for (const [host, found] of Object.entries(await prove(first, other.requests, {outcome, redact: redactPath}))) if (hosts[host]) hosts[host].proof = found;
    return "compared";
  } catch (error) {
    return `the second browser failed (${String(error.message || error).slice(0, 120)})`;
  } finally {
    await removeProfile(profile);
  }
}

const NOWHERE = /^(?:127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1?)$/;
/** True when this Mac's own resolver sends `host` nowhere: its filter blocks the site, whatever browser asks. */
export async function blockedHere(host, lookup = dns.lookup) {
  try { const found = await lookup(host, {all: true}); return found.length > 0 && found.every((a) => NOWHERE.test(a.address)); } catch { return false; }
}

/** Why a site could not be measured, from what its configurations reported. */
export function loadCause(failures, here) {
  if (here) return "this Mac's own filter blocks the site (not measured, and not worked around)";
  if (failures.some((f) => /^HTTP (?:401|402|403|406|429|503)$|bot challenge/.test(f))) return "the site refuses headless browsers (not worked around)";
  return "the page did not load, on a second try too";
}

/** Free space on the volume holding `dir`, in GB. */
export function freeGB(dir) {
  const s = fs.statfsSync(dir);
  return Math.round(s.bavail * s.bsize / 1e8) / 10;
}

const parents = (host) => host.split(".").map((_, i, parts) => parts.slice(i).join(".")).filter((name) => name.includes("."));
// The reference: this Mac's own cached lists, independent of the companion's. Pro++ covers ads and trackers; the
// threat-intelligence feed covers malware, phishing and scams.
const REFERENCE = {ads: "hagezi-pro.plus.txt", malware: "hagezi-threat-intel-full.txt"};

/** Which of `hosts` the reference lists name (a listed domain covers its subdomains), with each list's date. */
export function referenceLists(hosts, feedsDir) {
  const dir = path.join(feedsDir, "blocklists"), wanted = new Set(hosts.flatMap(parents)), out = {lists: {}};
  for (const [kind, file] of Object.entries(REFERENCE)) {
    const full = path.join(dir, file);
    if (!fs.existsSync(full)) { out[kind] = null; continue; }
    const listed = new Set();
    for (const line of fs.readFileSync(full, "utf8").split("\n")) { const name = line.trim(); if (wanted.has(name)) listed.add(name); }
    out[kind] = hosts.filter((h) => parents(h).some((name) => listed.has(name))).sort();
    out.lists[kind] = {file, date: fs.statSync(full).mtime.toISOString().slice(0, 10)};
  }
  return out;
}

/** Why a third party may receive an identifier and still not be a tracker: a visitor would lose something real without
 *  it. A third party that receives one for any other reason, reviewed or not, counts as a tracker. */
export const SERVES = Object.freeze(["bot or fraud check", "sign-in", "payment", "consent", "paywall", "the site's own company", "signed media", "video stream", "maps", "site chat", "accessibility tool"]);
// Cookies bot and fraud vendors set for their checks: Cloudflare, DataDome, Akamai, HUMAN (PerimeterX) and Imperva.
const BOT_COOKIE = /^cookie (?:__cf_bm|_cfuvid|cf_clearance|datadome|_abck|bm_sz|bm_sv|ak_bmsc|_px[\w]*|pxhd|incap_ses_\w+|visid_incap_\w+|nlbi_\w+)$/;
const botOnly = (line) => { const names = /\[(.*)\]$/.exec(line)?.[1].split(", ") || []; return names.length > 0 && names.every((n) => BOT_COOKIE.test(n)); };
const hostName = (url) => { try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return url; } };

/** The function a review gives for a party receiving an identifier on `siteUrl` through `samples` (request lines as
 *  byHost keeps them), or null: then it counts as a tracker. A review may be limited to some sites (`on`, host names)
 *  to some request paths (`paths`, regular expressions) and to some identifiers (`names`, as the record writes them:
 *  "query traceid"): the same party's other requests, or other identifiers on these, are tracking. */
export function servesOn(review, siteUrl, samples = []) {
  // A request whose only identifiers are a bot vendor's cookies is that vendor's bot or fraud check, on any host.
  const other = samples.filter((line) => !botOnly(line));
  if (samples.length && !other.length) return "bot or fraud check";
  samples = other;
  if (!review || review.verdict !== "leave") return null;
  if (review.on && !review.on.includes(hostName(siteUrl))) return null;
  // A party that does more than one named thing lists the others, each with its own paths, under `also`.
  const functions = [review, ...(review.also || [])].filter((f) => SERVES.includes(f.serves)).map((f) => ({serves: f.serves, paths: f.paths?.map((p) => new RegExp(p)), names: f.names}));
  const named = (line) => (/\[(.*)\]$/.exec(line)?.[1] || "").split(", ");
  if (!functions.length) return null;
  const used = new Set();
  for (const line of samples) {
    const f = functions.find((x) => (!x.paths || x.paths.some((re) => re.test(line.split(" ")[1] || ""))) && (!x.names || named(line).every((n) => x.names.includes(n))));
    if (!f) return null;
    used.add(f.serves);
  }
  return used.size ? [...used].join(", ") : functions[0].serves;
}

// Per configuration, over third parties. Requests: attempted by the browser, blocked by the extension, stopped by this
// Mac's DNS or proxy filter, reached a server, and the same four for requests carrying an identifier. Hosts: distinct
// hosts, since a page that re-requests a blocked address thousands of times would swamp request counts.
const ZERO = () => ({attempted: 0, extension: 0, network: 0, reached: 0, late: 0, id: 0, idExtension: 0, idNetwork: 0, idReached: 0, idLate: 0,
  provenTrackers: 0, provenFunctional: 0, unjudged: 0,
  hosts: 0, hostsReached: 0, extHosts: 0, netHosts: 0, idHosts: 0, idParties: 0, idTrackers: 0, idFunctional: 0,
  listedHosts: 0, listedExt: 0, listedNet: 0, listedReached: 0, malwareHosts: 0, malwareReached: 0});
// A host attempted this many times in one load is a retry loop, reported on its own.
const LOOP = 500;

/**
 * The score: sites that loaded in both configurations (refusals are listed, not counted); per configuration, third-party
 * requests and hosts, what the companion blocked and what this Mac's DNS or proxy filter stopped, what reached a server,
 * requests carrying an identifier, and hosts on the reference ad/tracker and malware lists. A party is counted as
 * receiving an identifier when the extension let one go to it: it reached a server, or only this Mac's own filter
 * stopped it. Those parties split into trackers and functional services (servesOn). Also per-site rows; every party the
 * product let an identifier go to, with its sites, requests and review; reference-listed hosts still reached; the
 * unlisted parties that still received identifiers (candidates for its learner); and retry loops. `reviews` maps a party
 * to {verdict, reason, serves, on, paths}.
 */
export function realSummary(record, {base = "chrome", product = "standard", top = 15, reviews = {}} = {}) {
  const names = [base, product];
  const ads = new Set(record.reference?.ads || []), malware = new Set(record.reference?.malware || []);
  const refused = [], rows = [], loops = [], totals = Object.fromEntries(names.map((n) => [n, ZERO()]));
  const parties = new Map(), listedReached = new Map(), malwareReached = new Map();
  const every = () => Object.fromEntries(names.map((n) => [n, new Set()]));
  const everyIdParty = every(), everyTracker = every(), everyFunctional = every();
  // Parties by what a second browser proved, on the sites where it could be compared in both configurations.
  const provenTracker = every(), provenFunctional = every(), unjudged = every(), provenParties = new Map();
  let compared = 0;
  const add = (into, from) => { for (const [k, v] of Object.entries(from || {})) into[k] = (into[k] || 0) + v; };
  for (const site of record.sites) {
    const configs = names.map((n) => site.configs[n]);
    const why = configs.map((c, i) => !c ? `${names[i]}: not run` : c.error ? `${names[i]}: ${c.error}` : c.refused ? `${names[i]}: ${c.refused}` : null).filter(Boolean);
    if (why.length) { refused.push({url: site.url, category: site.category, why: why.join("; "), ...(site.cause ? {cause: site.cause} : {})}); continue; }
    const row = {url: site.url, category: site.category};
    const comparable = configs.every((c) => c.proof === "compared");
    if (comparable) compared++;
    for (const n of names) {
      const t = ZERO(), here = new Map();
      for (const [host, h] of Object.entries(site.configs[n].hosts)) {
        if (!h.third) continue;
        t.hosts++;
        for (const k of ["attempted", "extension", "network", "reached", "late", "id", "idExtension", "idNetwork", "idReached", "idLate"]) t[k] += h[k] || 0;
        if (h.reached) t.hostsReached++;
        if (h.extension) t.extHosts++;
        if (h.network) t.netHosts++;
        const sent = (h.idReached || 0) + (h.idNetwork || 0);
        if (sent) {
          t.idHosts++;
          const q = here.get(h.party) || {samples: []};
          q.samples.push(...Object.keys(h.idRequests || {}));
          here.set(h.party, q);
        }
        if (ads.has(host)) {
          t.listedHosts++;
          if (h.reached) t.listedReached++;
          if (h.extension) t.listedExt++; else if (h.network) t.listedNet++;
        }
        if (malware.has(host)) { t.malwareHosts++; if (h.reached) t.malwareReached++; }
        if (h.attempted >= LOOP) loops.push({url: site.url, config: n, host, attempts: h.attempted, blockedBy: h.extension ? "companion" : h.network ? "network filter" : null});
        if (n !== product) continue;
        const p = parties.get(h.party) || {party: h.party, sites: new Set(), trackerSites: new Set(), serves: new Set(), hosts: new Set(), idReached: 0, idSent: 0, idLate: 0, extension: 0, listed: false, names: {}, requests: {}};
        p.idReached += h.idReached || 0; p.idSent += sent; p.idLate += h.idLate || 0; p.extension += h.extension; p.listed ||= ads.has(host);
        add(p.names, h.idNames); add(p.requests, h.idRequests);
        if (sent) { p.sites.add(site.url); p.hosts.add(host); }
        parties.set(h.party, p);
        if (h.reached && ads.has(host)) listedReached.set(host, (listedReached.get(host) || 0) + 1);
        if (h.reached && malware.has(host)) malwareReached.set(host, (malwareReached.get(host) || 0) + 1);
      }
      for (const [party, q] of here) {
        const serves = servesOn(reviews[party], site.url, q.samples);
        everyIdParty[n].add(party);
        (serves ? everyFunctional : everyTracker)[n].add(party);
        t[serves ? "idFunctional" : "idTrackers"]++;
        if (n !== product) continue;
        if (serves) parties.get(party).serves.add(serves); else parties.get(party).trackerSites.add(site.url);
      }
      if (comparable) {
        const found = new Map(), maybe = new Set();
        for (const h of Object.values(site.configs[n].hosts)) {
          if (!h.third || !h.proof) continue;
          if (h.proof.unjudged.length) maybe.add(h.party);
          if (!h.proof.proven.length) continue;
          const q = found.get(h.party) || found.set(h.party, {samples: [], names: new Set()}).get(h.party);
          q.samples.push(...h.proof.samples);
          for (const name of h.proof.proven) q.names.add(name);
        }
        for (const [party, q] of found) {
          const serves = servesOn(reviews[party], site.url, q.samples);
          (serves ? provenFunctional : provenTracker)[n].add(party);
          t[serves ? "provenFunctional" : "provenTrackers"]++;
          if (n !== product || serves) continue;
          const p = provenParties.get(party) || provenParties.set(party, {party, sites: new Set(), names: new Set(), requests: new Set()}).get(party);
          p.sites.add(site.url);
          for (const name of q.names) p.names.add(name);
          for (const line of q.samples) p.requests.add(line);
        }
        for (const party of maybe) if (!found.has(party)) { unjudged[n].add(party); t.unjudged++; }
      }
      t.idParties = here.size;
      row[n] = t;
      for (const k of Object.keys(t)) totals[n][k] += t[k];
    }
    rows.push(row);
  }
  // Across the sample a party counts once, however many sites it is on; one that tracks anywhere is a tracker.
  for (const n of names) {
    totals[n].idParties = everyIdParty[n].size;
    totals[n].idTrackers = everyTracker[n].size;
    totals[n].idFunctional = [...everyFunctional[n]].filter((p) => !everyTracker[n].has(p)).length;
    totals[n].provenTrackers = provenTracker[n].size;
    totals[n].provenFunctional = [...provenFunctional[n]].filter((p) => !provenTracker[n].has(p)).length;
    totals[n].unjudged = [...unjudged[n]].filter((p) => !provenTracker[n].has(p) && !provenFunctional[n].has(p)).length;
  }
  rows.sort((a, b) => b[product].idTrackers - a[product].idTrackers || b[product].idReached - a[product].idReached || b[product].reached - a[product].reached || a.url.localeCompare(b.url));
  const most = (map, n) => Object.entries(map).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n).map(([k]) => k);
  const receivers = [...parties.values()].filter((p) => p.idSent).map((p) => {
    const review = reviews[p.party] || {};
    return {party: p.party, sites: [...p.sites].sort(), hosts: [...p.hosts].sort(), idReached: p.idReached, idSent: p.idSent, idLate: p.idLate, listed: p.listed,
      names: most(p.names, 4), requests: most(p.requests, 4), tracker: p.trackerSites.size > 0, trackerSites: [...p.trackerSites].sort(),
      serves: p.trackerSites.size ? null : [...p.serves].sort().join(", "), verdict: review.verdict || null, reason: review.reason || null};
  }).sort((a, b) => b.tracker - a.tracker || b.sites.length - a.sites.length || b.idSent - a.idSent || a.party.localeCompare(b.party));
  // Unlisted: the companion blocked nothing from the party on any site, and it still received identifiers on two or more.
  // Parties the learner never learns (bot checks, payments, sign-in, consent) are left out: they are not candidates.
  const unlisted = [...parties.values()].filter((p) => p.extension === 0 && p.sites.size >= 2 && !NEVER_LEARN.has(p.party))
    .map((p) => ({party: p.party, sites: p.sites.size, idReached: p.idReached, reference: p.listed, names: most(p.names, 3)}))
    .sort((a, b) => b.sites - a.sites || b.idReached - a.idReached || a.party.localeCompare(b.party)).slice(0, top);
  const ranked = (map) => [...map].map(([host, sites]) => ({host, sites})).sort((a, b) => b.sites - a.sites || a.host.localeCompare(b.host));
  return {date: record.sample?.date, started: record.started, chrome: record.chrome, settleMs: record.settleMs, journey: Boolean(record.journey), lists: record.reference?.lists || {},
    sites: rows.length, of: record.sites.length, sample: record.sample?.sites || record.sites.length, stopped: record.stopped || null, totals, rows, refused, receivers, unlisted,
    compared, layers: layersOf(record),
    proven: [...provenParties.values()].map((p) => ({party: p.party, sites: [...p.sites].sort(), names: [...p.names].slice(0, 6), requests: [...p.requests].slice(0, 4)}))
      .sort((a, b) => b.sites.length - a.sites.length || a.party.localeCompare(b.party)),
    listedReached: ranked(listedReached).slice(0, top), listedReachedHosts: listedReached.size, malwareReached: ranked(malwareReached),
    loops: loops.sort((a, b) => b.attempts - a.attempts)};
}

/** The review of identifier-receiving parties (lab/data/real-sites-id-hosts.json) as {party: review}. */
export function loadReviews(file = new URL("../data/real-sites-id-hosts.json", import.meta.url)) {
  try { return Object.fromEntries((JSON.parse(fs.readFileSync(file, "utf8")).parties || []).map(({party, verdict, reason, serves, on, paths, names, also}) => [party, {verdict, reason, serves, on, paths, names, also}])); } catch { return {}; }
}
