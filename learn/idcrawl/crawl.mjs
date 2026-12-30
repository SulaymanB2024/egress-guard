// Offline-labelled, logged-out differential crawl of the existing public roster.
// One disposable Chrome at a time, A1 and A2 reuse A, B1 uses an independent B.
// No site-specific bypass, raw request value, digest, URL path or error message
// is written. The only automated interaction is the packaged reject-only CMP.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {randomUUID} from "node:crypto";
import {spawnSync} from "node:child_process";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";
import {launch, sleep, stockProfile, removeProfile, DEFAULT_CHROME} from "../../tests/browser/support/cdp.mjs";
import {ARMS, BODY_LIMIT, MAX_FIELDS, createDifferentialRun, structuralPath} from "./differential.mjs";
import {makeConsentExtension, enableRejectOnly} from "./consent.mjs";
// Existing real-site scorer still imports these pure legacy helpers.
// This nightly engine never uses them.
export {tokensOf, label} from "./legacy.mjs";

const require = createRequire(import.meta.url);
const {siteOf, normalizeHost} = require("../../browser/core/hosts.js");
const learner = require("../../browser/core/learner.js");
const idm = require("../../browser/core/id-model.js");
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const MAX_REQUESTS = 1200, MAX_POST_FETCHES = 100;
const keyName = (key) => key.split(/[.[\]]+/).filter(Boolean).pop() || "";
const describe = (value, key, surface) => surface === "header" ? {} : {
  f: idm.features(value, keyName(key), surface), heur: Boolean(learner.identifies(value, keyName(key), surface, null)),
};

// Only visible content links on the same registrable site; no auth/payment,
// privacy form, downloads, submissions or arbitrary outbound expansion.
const LINKS = `(() => {
  const out = [];
  for (const a of document.querySelectorAll("a[href]")) {
    let u; try { u = new URL(a.href, location.href); } catch { continue; }
    if (!/^https?:$/.test(u.protocol) || u.username || u.password || u.search || (u.hash && u.pathname === location.pathname)) continue;
    const r = a.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) continue;
    out.push(u.origin + u.pathname);
    if (out.length >= 300) break;
  }
  return out;
})()`;
const NOT_CONTENT = /(sign|log)[-_]?(in|on|up|out)|account|oauth|auth|subscri|newsletter|cart|checkout|basket|subscribe|register|password|reset|verify|privacy|terms|cookie|contact|help|support|careers|about|captcha|challenge|\.(pdf|jpg|png|zip|exe|dmg)$/i;
export function pickInner(links, page) {
  const party = siteOf(new URL(page).hostname), current = new URL(page).pathname;
  const safe = [...new Set(links)].filter((url) => {
    try {
      const p = new URL(url);
      return /^https?:$/.test(p.protocol) && !p.username && !p.password && !p.search && !p.hash && siteOf(p.hostname) === party &&
        p.pathname !== current && p.pathname !== "/" && !NOT_CONTENT.test(p.pathname);
    } catch { return false; }
  });
  return safe.find((u) => /\/(?:news|article|story|stories|blog|post|read|202[0-9])(?:\/|$)/i.test(new URL(u).pathname) &&
    new URL(u).pathname.split("/").filter(Boolean).length >= 2) ||
    safe.find((u) => new URL(u).pathname.split("/").filter(Boolean).length >= 2 && new URL(u).pathname.length >= 20) || safe[0] || null;
}

// DOM checks return booleans only. A CAPTCHA embedded in a substantial ordinary
// article is not itself a blocked page. Never interact with these challenges.
const PAGE_CHECK = `(() => {
  const body = document.body, text = (body?.innerText || '').slice(0, 3000);
  const refusal = /just a moment|access denied|attention required|are you a robot|verify (?:that )?you are (?:a )?human|request blocked|pardon our interruption|unusual traffic|complete (?:the )?captcha|enable javascript and cookies to continue|checking your browser/i;
  const shown = (el) => !!el && el.getBoundingClientRect().width > 0 && el.getBoundingClientRect().height > 0 && getComputedStyle(el).visibility !== 'hidden';
  const challenge = Array.from(document.querySelectorAll('#challenge-form,#cf-challenge-running,#challenge-stage,[id^="cf-chl"],form[action*="challenge-platform"]')).some(shown);
  const captcha = text.length < 2000 && Array.from(document.querySelectorAll('iframe[src*="captcha"],iframe[src*="challenges.cloudflare.com"],.g-recaptcha,.h-captcha')).some(shown);
  return {challenge: refusal.test(document.title || '') || refusal.test(text) || challenge || captcha,
    ready: document.readyState === 'complete', host: location.hostname};
})()`;

export function pageStatus({main, loaded, navigationError, check, expectedSite, limited = false}) {
  if (main?.status >= 400) return `http_${main.status}`;
  if (main?.challenge || check?.challenge) return "challenge";
  const error = String(navigationError || main?.error || "");
  if (/ERR_(?:INTERNET_DISCONNECTED|NAME_NOT_RESOLVED|TUNNEL_CONNECTION_FAILED|PROXY|ADDRESS_UNREACHABLE|CONNECTION_REFUSED|NETWORK_CHANGED|BLOCKED)/.test(error)) return "network_unavailable";
  if (error || !loaded || !check?.ready || !main?.responded || !main.status) return "timeout_or_failed";
  if (siteOf(check.host) !== expectedSite) return "redirected_off_site";
  if (limited) return "capture_limited";
  return "ok";
}

// Join CDP ExtraInfo to the exact redirect hop. A missing or ambiguous extra
// record must not borrow Cookie/header values from a neighbouring request.
export function joinExtra(chain) {
  let i = 0;
  for (const hop of chain.hops) {
    if (hop.wantsExtra === null) break;
    if (!hop.wantsExtra) continue;
    if (i >= chain.extras.length) break;
    hop.extra = chain.extras[i++];
  }
}
function response(hop, res, hasExtra) {
  if (!hop) return;
  hop.responded = true; hop.status = res.status;
  hop.cached ||= Boolean(res.fromDiskCache || res.fromPrefetchCache);
  hop.fromServiceWorker ||= Boolean(res.fromServiceWorker);
  hop.wantsExtra = hasExtra === true;
  hop.challenge = Object.entries(res.headers || {}).some(([key, value]) =>
    (key.toLowerCase() === "cf-mitigated" && String(value).toLowerCase() === "challenge") || key.toLowerCase() === "x-sucuri-block");
}
const postType = (headers) => String(Object.entries(headers || {}).find(([k]) => k.toLowerCase() === "content-type")?.[1] || "").toLowerCase();

/** CDP capture for one browser/profile. All values become HMACs at the listener,
 * before they can enter the retained page matrix or request artifact. */
export function captureRequests({cdp, on, differential, pageSession, mainFrame}) {
  const sessions = new Set([pageSession]);
  let capture = null;
  const key = (s, id) => `${s}:${id}`;
  const chainFor = (session, id) => {
    if (!capture || !sessions.has(session)) return null;
    const k = key(session, id);
    let c = capture.chains.get(k);
    if (!c) {
      if (capture.chains.size >= MAX_REQUESTS) { capture.limited = true; return null; }
      capture.chains.set(k, c = {hops: [], extras: []});
    }
    return c;
  };
  on("Target.attachedToTarget", async (p, parent) => {
    if (!sessions.has(parent)) return;
    sessions.add(p.sessionId);
    try {
      if (/^(iframe|worker|shared_worker)$/.test(p.targetInfo.type)) await cdp("Network.enable", {maxPostDataSize: BODY_LIMIT}, p.sessionId);
      if (p.targetInfo.type === "iframe") await cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, p.sessionId);
    } catch {}
    try { await cdp("Runtime.runIfWaitingForDebugger", {}, p.sessionId); } catch {}
  });
  on("Network.requestWillBeSent", (p, s) => {
    if (!capture || p.type === "Preflight") return;
    const chain = chainFor(s, p.requestId);
    if (!chain) return;
    if (chain.hops.length && p.redirectResponse) response(chain.hops.at(-1), p.redirectResponse, p.redirectHasExtraInfo);
    if (chain.hops.length >= 12) { capture.limited = true; return; }
    const req = p.request;
    const r = differential.sealRequest({url: req.url, method: req.method, type: p.type, headers: req.headers});
    if (!r) return;
    r.main = s === pageSession && p.type === "Document" && p.frameId === mainFrame;
    r.wantsExtra = null;
    r.post = [];
    if (req.method === "POST" && (req.hasPostData || typeof req.postData === "string")) {
      const type = postType(req.headers);
      // Don't inspect binary, multipart or arbitrary upload bodies. CDP's
      // inline postData is only a fallback for known JSON/form POSTs.
      if (!type || /(?:application\/json|\+json|application\/x-www-form-urlencoded)/.test(type)) {
        if (typeof req.postData === "string") r.post = differential.sealFields({body: req.postData});
        if (capture.postFetches < MAX_POST_FETCHES) {
          capture.postFetches++;
          const generation = capture;
          const pending = cdp("Network.getRequestPostData", {requestId: p.requestId}, s).then(({postData}) => {
            if (capture === generation && chain.hops.at(-1) === r && typeof postData === "string") r.post = differential.sealFields({body: postData});
          }).catch(() => {});
          generation.pending.push(pending);
        } else { capture.limited = true; }
      }
    }
    chain.hops.push(r);
    joinExtra(chain);
  });
  on("Network.requestWillBeSentExtraInfo", (p, s) => {
    const chain = chainFor(s, p.requestId);
    if (!chain || chain.extras.length >= 12) return;
    chain.extras.push(differential.sealFields({headers: p.headers}).map((t) => ({...t, receiptEligible: true})));
    joinExtra(chain);
  });
  on("Network.responseReceived", (p, s) => {
    const chain = capture?.chains.get(key(s, p.requestId));
    if (!chain) return;
    response(chain.hops.at(-1), p.response, p.hasExtraInfo);
    joinExtra(chain);
  });
  on("Network.requestServedFromCache", (p, s) => {
    const r = capture?.chains.get(key(s, p.requestId))?.hops.at(-1);
    if (r) r.cached = true;
  });
  on("Network.loadingFailed", (p, s) => {
    const r = capture?.chains.get(key(s, p.requestId))?.hops.at(-1);
    if (r) r.error = p.errorText || "failed";
  });
  return {
    start() { capture = {chains: new Map(), postFetches: 0, pending: [], limited: false}; },
    async finish() {
      const current = capture;
      await Promise.race([Promise.allSettled(current.pending), sleep(2500)]);
      capture = null;
      const list = [];
      for (const chain of current.chains.values()) {
        joinExtra(chain);
        for (const r of chain.hops) {
          const query = r.fields.filter((t) => t.surface === "query");
          const provisional = r.fields.filter((t) => t.surface === "header" || t.surface === "cookie");
          // Actual ExtraInfo headers replace the provisional names/values.
          // Missing actual headers are labelled attempt-only, even on HTTP 200.
          const fields = [...query, ...(r.extra || provisional), ...r.post];
          if (fields.length >= MAX_FIELDS) current.limited = true;
          list.push({...r, fields: fields.slice(0, MAX_FIELDS)});
        }
      }
      return {requests: list, limited: current.limited};
    },
  };
}

async function loadArm({chrome, profile, differential, extension, home, publisher, inner, wantInner, deadline, settle, timeout}) {
  stockProfile(profile);
  const browser = launch({bin: chrome, profile, args: ["--window-size=1440,900", "--lang=en-US"], timeout: 12000, detached: false});
  const pages = [];
  try {
    await enableRejectOnly(browser, extension);
    const {cdp, on, evaluate} = browser;
    const urls = [home, ...(inner ? [inner] : [])];
    for (let i = 0; i < urls.length; i++) {
      if (Date.now() >= deadline - 15000) { pages.push({status: "skipped_budget"}); continue; }
      // A new tab for each planned page prevents an earlier document's late
      // requests from contaminating an inner-page cell. Profile state persists.
      const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
      const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
      let loaded = false;
      let stopHome = false;
      try {
        await cdp("Page.enable", {}, page);
        await cdp("Network.enable", {maxPostDataSize: BODY_LIMIT}, page);
        const frame = (await cdp("Page.getFrameTree", {}, page)).frameTree.frame.id;
        const collector = captureRequests({cdp, on, differential, pageSession: page, mainFrame: frame});
        await cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, page);
        on("Page.loadEventFired", (_, session) => { if (session === page) loaded = true; });
        collector.start();
        let navigationError = null;
        try { navigationError = (await cdp("Page.navigate", {url: urls[i]}, page)).errorText; } catch { navigationError = "navigate_failed"; }
        const end = Math.min(deadline - 10000, Date.now() + timeout);
        while (!navigationError && !loaded && Date.now() < end) await sleep(100);
        if (!navigationError && loaded) await sleep(Math.min(settle, Math.max(0, deadline - Date.now() - 10000)));
        let check = null;
        try { check = await Promise.race([evaluate(page, PAGE_CHECK), sleep(2500).then(() => null)]); } catch {}
        const captured = await collector.finish();
        const mainHops = captured.requests.filter((r) => r.main);
        const main = mainHops.find((r) => r.challenge || r.status >= 400) || mainHops.at(-1);
        const status = pageStatus({main, loaded, navigationError, check, expectedSite: publisher, limited: captured.limited});
        pages.push({status, requests: status === "ok" ? captured.requests : []});
        stopHome = status !== "ok" && i === 0;
        if (wantInner && i === 0 && !stopHome) {
          let links = [];
          try { links = await Promise.race([evaluate(page, LINKS), sleep(2500).then(() => [])]) || []; } catch {}
          inner = pickInner(links, home);
          if (inner) urls.push(inner);
        }
      } finally { try { await cdp("Target.closeTarget", {targetId}); } catch {} }
      if (stopHome) break;
    }
    return {pages, inner};
  } finally { await browser.close(); }
}

function options(argv) {
  const o = {sites: [path.join(root, "lab/data/real-sites.json"), path.join(here, "sites.txt")], limit: 0, inner: true,
    settle: 6000, timeout: 30000, chrome: DEFAULT_CHROME, out: null, profiles: null, minutes: 40};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], next = () => argv[++i];
    if (a === "--sites") o.sites = next().split(",");
    else if (a === "--limit") o.limit = Number(next());
    else if (a === "--shards") { next(); } // compatibility: always serial, no parallel browsers
    else if (a === "--inner") o.inner = Number(next()) !== 0;
    else if (a === "--settle") o.settle = Number(next());
    else if (a === "--chrome") o.chrome = next();
    else if (a === "--out") o.out = next();
    else if (a === "--profiles") o.profiles = next();
    else if (a === "--minutes") o.minutes = Math.min(40, Number(next()));
    else throw new Error("unknown crawl option");
  }
  if (!Number.isFinite(o.minutes) || o.minutes <= 0 || !Number.isFinite(o.settle) || o.settle < 0) throw new Error("invalid crawl budget");
  return o;
}
export function readSites(files) {
  const urls = [];
  for (const f of files) {
    if (!fs.existsSync(f)) continue;
    const text = fs.readFileSync(f, "utf8");
    if (f.endsWith(".json")) for (const s of JSON.parse(text).sites || []) urls.push(s.url);
    else for (const line of text.split("\n")) { const u = line.trim(); if (u && !u.startsWith("#")) urls.push(u); }
  }
  const seen = new Set();
  return urls.filter((url) => {
    try {
      const u = new URL(url), pub = siteOf(u.hostname);
      if (!/^https?:$/.test(u.protocol) || !normalizeHost(u.hostname) || !pub || u.username || u.password || u.search || u.hash || seen.has(pub)) return false;
      seen.add(pub); return true;
    } catch { return false; }
  });
}
const matrixRow = (publisher, page) => ({publisher, page, arms: Object.fromEntries(ARMS.map((a) => [a, "not_attempted"]))});
const complete = (row) => ARMS.every((arm) => row.arms[arm] === "ok");
function atomic(out, name, text) {
  const file = path.join(out, name), tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, text, {mode: 0o600}); fs.renameSync(tmp, file);
}
const ndjson = (rows) => rows.map((r) => JSON.stringify(r)).join("\n") + (rows.length ? "\n" : "");

export async function crawl(o) {
  const out = o.out;
  fs.mkdirSync(out, {recursive: true, mode: 0o700});
  if (fs.existsSync(path.join(out, "run.json"))) throw new Error("run already committed");
  const free = fs.statfsSync(out); if (free.bavail * free.bsize < 5e9) throw new Error("crawl storage below floor");
  const sites = readSites(o.sites).slice(0, o.limit || undefined);
  const loopbackOnly = sites.every((url) => new URL(url).hostname.endsWith(".localhost"));
  const witnessRequired = o.requireWitness !== false || !loopbackOnly;
  // Re-check the existing local availability witness before each arm, not
  // just when the nightly process started. No active network probes here.
  const online = () => !witnessRequired || spawnSync("/usr/bin/python3", ["-B", "-m", "learn.id_nightly", "--availability-check"],
    {cwd: root, stdio: "ignore", timeout: 6000}).status === 0;
  const matrix = sites.map((url) => matrixRow(siteOf(new URL(url).hostname), 0));
  const differential = createDifferentialRun({describe});
  const profiles = fs.mkdtempSync(path.join(o.profiles || os.tmpdir(), "eg-idcrawl-"));
  const started = new Date(), deadline = started.getTime() + o.minutes * 60000;
  let cleaned = false, consentReady = false, fieldCount = 0, witnessLost = false;
  const requestShapes = [];
  try {
    const extension = makeConsentExtension(root, path.join(profiles, "consent"));
    const a = path.join(profiles, "A"), b = path.join(profiles, "B");
    fs.mkdirSync(a, {mode: 0o700}); fs.mkdirSync(b, {mode: 0o700});
    for (let i = 0; i < sites.length; i++) {
      const home = sites[i], publisher = siteOf(new URL(home).hostname), primary = matrix.find((r) => r.publisher === publisher && r.page === 0);
      let inner = null, innerRow = null;
      for (const arm of ARMS) {
        // Don't start another Chrome unless this triplet can make progress.
        if (Date.now() >= deadline - 20000 || fieldCount >= 250000) { primary.arms[arm] = "skipped_budget"; if (innerRow) innerRow.arms[arm] = "skipped_budget"; continue; }
        const previous = ARMS.slice(0, ARMS.indexOf(arm));
        if (previous.some((a) => primary.arms[a] !== "ok")) { primary.arms[arm] = "skipped_after_incomplete"; if (innerRow) innerRow.arms[arm] = "skipped_after_incomplete"; continue; }
        if (witnessLost || !online()) {
          witnessLost = true; primary.arms[arm] = "witness_unavailable"; if (innerRow) innerRow.arms[arm] = "witness_unavailable"; continue;
        }
        const comparableInner = innerRow && previous.every((a) => innerRow.arms[a] === "ok") ? inner : null;
        let result;
        try {
          result = await loadArm({...o, profile: arm === "B1" ? b : a, home, publisher, inner: comparableInner, wantInner: arm === "A1" && o.inner,
            differential, extension, deadline});
          consentReady = true;
        } catch { primary.arms[arm] = "browser_or_consent_unavailable"; if (innerRow) innerRow.arms[arm] = primary.arms[arm]; continue; }
        if (arm === "A1" && result.inner) { inner = result.inner; innerRow = matrixRow(publisher, 1); matrix.push(innerRow); }
        for (const [j, row] of [primary, ...(innerRow ? [innerRow] : [])].entries()) {
          const page = result.pages[j]; row.arms[arm] = page?.status || (j === 1 && !comparableInner && arm !== "A1" ? "skipped_after_incomplete" : "not_attempted");
          if (page?.status !== "ok") continue;
          fieldCount += page.requests.reduce((n, r) => n + r.fields.length, 0);
          if (fieldCount > 250000) { row.arms[arm] = "capture_limited"; continue; }
          differential.recordPage(arm, {publisher, page: j, requests: page.requests});
          // Do not emit individual URL values or hashes. This is an aggregate
          // shape inventory (not a label join or receipt claim).
          const shapes = new Map();
          for (const r of page.requests) {
            if (r.challenge || [402, 403, 429].includes(r.status)) continue;
            const row = {visit: arm, site: publisher, page: j, host: r.host, party: r.party, path: r.path, method: r.method, type: r.type,
              keys: [...new Set(r.fields.filter((f) => f.surface === "query").map((f) => f.name))].sort(),
              bodyKeys: [...new Set(r.fields.filter((f) => f.surface === "body").map((f) => f.name))].sort(),
              headerKeys: [...new Set(r.fields.filter((f) => f.surface === "header").map((f) => f.name))].sort(),
              cookieKeys: [...new Set(r.fields.filter((f) => f.surface === "cookie").map((f) => f.name))].sort(),
              outcome: r.responded ? (r.cached || r.fromServiceWorker ? "cache_or_service_worker" : "response_observed") : r.error ? "failed" : "pending"};
            const key = JSON.stringify(row), prior = shapes.get(key);
            if (prior) prior.count++; else shapes.set(key, {...row, count: 1});
          }
          requestShapes.push(...shapes.values());
        }
      }
    }
  } finally { cleaned = await removeProfile(profiles); }
  const result = differential.finish();
  const qualified = matrix.filter(complete).length, labels = result.tokens.filter((r) => r.kind !== "unlabelled").length;
  const status = !cleaned || !consentReady || !qualified || !labels ? "unavailable" : qualified < matrix.length ? "partial" : "ok";
  const d = started;
  const day = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,"0")}-${String(d.getDate()).padStart(2,"0")}`;
  const meta = {schema: 2, runId: randomUUID(), day, status, sites: sites.length, matrix, qualifiedTriplets: qualified, plannedTriplets: matrix.length,
    labelled: cleaned ? labels : 0, rejectOnly: consentReady, profilesRemoved: cleaned, trainingEligible: false, features: idm.FEATURES};
  // Commit data first, then the completion marker. A killed run cannot look
  // complete solely because tokens.jsonl happens to exist.
  atomic(out, "tokens.jsonl", ndjson(cleaned ? result.tokens : []));
  atomic(out, "requests.jsonl", ndjson(cleaned ? requestShapes : []));
  atomic(out, "shadow-endpoints.jsonl", ndjson(cleaned ? result.candidates : []));
  atomic(out, "run.json", JSON.stringify(meta, null, 1));
  console.log(`id crawl: ${status}; ${qualified}/${matrix.length} triplets, ${labels} labelled fields, ${cleaned ? result.candidates.length : 0} shadow shapes`);
  return meta;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  try {
    const o = options(process.argv.slice(2));
    const dir = process.env.EGRESS_GUARD_LEARN_DIR || path.join(os.homedir(), "Library/Application Support/egress-guard/learn");
    o.out ||= path.join(dir, "idcrawl", new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19));
    const meta = await crawl(o);
    process.exitCode = meta.status === "ok" ? 0 : meta.status === "partial" ? 75 : 69;
  } catch (e) { console.error(`id crawl unavailable (${e.name || "Error"})`); process.exitCode = 69; }
}
