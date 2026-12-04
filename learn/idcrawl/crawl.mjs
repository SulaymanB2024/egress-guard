// Differential crawl: labelled training data for the learned identifier detector (browser/core/id-model.js).
//   node learn/idcrawl/crawl.mjs [--sites FILE[,FILE]] [--limit N] [--shards 2] [--inner 1] [--settle MS] [--out DIR]
//                                [--minutes M]   stop starting new sites after M minutes (the nightly gives 45)
//
// Every site is loaded in profile A, loaded again in A later (a revisit, a new Chrome on the same profile), and loaded
// in profile B at the same time as the revisit. Each value a request carries (query parameter, cookie, body field) is
// then labelled by what it did, not by a list or a regex:
//   persistent  the same in both A loads, and nothing in B under the same key is it or more than 60% similar to it:
//               it follows this browser (Böttger et al. 2026; Englehardt et al. 2016; Randall et al., IMC 2022);
//   constant    the same in A and B: the page's own (a font list, a file hash, a site key, a title);
//   near        different in A and B but more than 60% similar: a counter, or an id built around a timestamp (_fbp is
//               fb.1.<time>.<random>), which this rule cannot tell apart; left out of training;
//   ephemeral   in A's first load, and the same key in A's revisit carries other values: per load (a nonce, a page-view
//               id, a timestamp);
//   unlabelled  the key did not come back, so nothing can be said.
// A persistent value that reaches the same third party from two sites in one profile is also marked `shared`.
//
// Values are held in memory for the run and never written: a row keeps a keyed hash (the key is random per run and never
// stored), the key name, the features (id-model.js features()) and the label. Chrome runs headless as itself in
// throwaway profiles, behind this Mac's DNS filter and proxy like the lab (lab/lib/realsites.mjs): read-only, it never
// clicks, types, signs in or accepts anything. A site that refuses headless Chrome is recorded as refused.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";
import {launch, sleep, stockProfile, removeProfile, DEFAULT_CHROME} from "../../tests/browser/cdp.mjs";
import {refusal, redactPath, outcome} from "../../lab/lib/realsites.mjs";

// The real-sites lab's own filter of constant values (name and shape), a second baseline once it is on this branch.
let constantValue = null;
try { ({constantValue} = await import("../../lab/lib/identify.mjs")); } catch {}

const require = createRequire(import.meta.url);
const {siteOf} = require("../../browser/core/hosts.js");
const learner = require("../../browser/core/learner.js");
const idm = require("../../browser/core/id-model.js");
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");

export const MIN_LEN = 8, MAX_LEN = 400, SIMILAR = 0.6;
const BODY_LIMIT = 65536, MAX_TOKENS = 120;

/** (surface, key, value) for every query parameter, cookie and body leaf of one request. */
export function tokensOf(r) {
  const out = [];
  const add = (surface, key, value) => {
    if (out.length >= MAX_TOKENS || value === null || value === undefined) return;
    const v = String(value).trim();
    if (v.length >= MIN_LEN && v.length <= MAX_LEN) out.push({surface, key: String(key).slice(0, 80), value: v});
  };
  try { for (const [k, v] of [...new URL(r.url).searchParams].slice(0, 60)) add("query", k, v); } catch {}
  for (const pair of String(r.cookie || "").split(";").slice(0, 64)) {
    const eq = pair.indexOf("=");
    if (eq > 0) add("cookie", pair.slice(0, eq).trim(), decode(pair.slice(eq + 1).trim()));
  }
  const body = r.body;
  if (typeof body === "string" && body && body.length <= BODY_LIMIT) {
    const walk = (value, at, depth) => {
      if (depth > 6 || out.length >= MAX_TOKENS) return;
      if (typeof value === "string") {
        if (/^\s*[[{]/.test(value)) { try { walk(JSON.parse(value), at, depth + 1); return; } catch {} }
        add("body", at, value);
      } else if (typeof value === "number") add("body", at, String(value));
      else if (Array.isArray(value)) value.slice(0, 50).forEach((v) => walk(v, `${at}[]`, depth + 1));
      else if (value && typeof value === "object") for (const [k, v] of Object.entries(value).slice(0, 100)) walk(v, at ? `${at}.${k}` : k, depth + 1);
    };
    const json = (text) => { try { return {value: JSON.parse(text)}; } catch { return null; } };
    const whole = json(body);
    if (whole) walk(whole.value, "", 0);
    else if (json(body.split("\n", 1)[0])) for (const line of body.split("\n").slice(0, 100)) { const l = json(line); if (l) walk(l.value, "", 0); }
    else if (/^[^=&{}<>\s]{1,100}=/.test(body)) { try { for (const [k, v] of [...new URLSearchParams(body)].slice(0, 100)) add("body", k, v); } catch {} }
  }
  return out;
}
function decode(s) { try { return decodeURIComponent(s); } catch { return s; } }

/** Ratcliff/Obershelp similarity of two strings, 0..1 (Englehardt et al. 2016 use it to tell ids from near-constants). */
export function similarity(a, b) {
  if (a === b) return 1;
  if (!a.length || !b.length) return 0;
  const matches = (x, y) => {
    if (!x.length || !y.length) return 0;
    let best = 0, bi = 0, bj = 0;
    const prev = new Array(y.length + 1).fill(0);
    for (let i = 1; i <= x.length; i++) {
      let diag = 0;
      for (let j = 1; j <= y.length; j++) {
        const keep = prev[j];
        prev[j] = x[i - 1] === y[j - 1] ? diag + 1 : 0;
        if (prev[j] > best) { best = prev[j]; bi = i; bj = j; }
        diag = keep;
      }
    }
    if (!best) return 0;
    return best + matches(x.slice(0, bi - best), y.slice(0, bj - best)) + matches(x.slice(bi), y.slice(bj));
  };
  const x = a.slice(0, 120), y = b.slice(0, 120);
  return 2 * matches(x, y) / (x.length + y.length);
}

/** The last name in a body key path ("user.ids[]" -> "ids"): what the companion and the model see as the key. */
export const keyName = (t) => t.surface === "body" ? t.key.split(/[.[\]]+/).filter(Boolean).pop() || "" : t.key;

/** The runtime's hand rules on one value (browser/core/learner.js, with the model switched off): the baseline. */
export function heuristic(t) {
  return learner.identifies(t.value, keyName(t), t.surface, null);
}
/** The hand rules less the lab's constant-value filter (lab/lib/identify.mjs), or null when that filter is absent. */
export function heuristicLab(t, path = "") {
  if (!constantValue) return null;
  return heuristic(t) && !(t.surface !== "cookie" && constantValue(t.key, t.value, {path}));
}

/** Same-site links on the loaded page that look like content (an article or a product), in page order. */
const LINKS = `(() => {
  const out = [];
  for (const a of document.querySelectorAll("a[href]")) {
    let u; try { u = new URL(a.href, location.href); } catch { continue; }
    if (!/^https?:$/.test(u.protocol) || u.hash && u.pathname === location.pathname) continue;
    const r = a.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) continue;
    out.push(u.origin + u.pathname);
    if (out.length >= 300) break;
  }
  return out;
})()`;
const NOT_CONTENT = /(sign|log)[-_]?(in|on|up)|account|subscri|newsletter|cart|checkout|basket|subscribe|register|password|privacy|terms|cookie|contact|help|support|careers|about|\.(pdf|jpg|png|zip)$/i;
export function pickInner(links, page) {
  const party = siteOf(new URL(page).hostname);
  const here = new URL(page).pathname;
  const ok = [...new Set(links)].filter((u) => {
    try {
      const p = new URL(u);
      return siteOf(p.hostname) === party && p.pathname !== here && p.pathname.split("/").filter(Boolean).length >= 1 && !NOT_CONTENT.test(p.pathname);
    } catch { return false; }
  });
  return ok.find((u) => new URL(u).pathname.split("/").filter(Boolean).length >= 2 && new URL(u).pathname.length >= 20) || ok[0] || null;
}

/** Load each url in turn in one Chrome on `profile`; returns per page {url, refused, requests, links}. */
async function loadPages({chrome, profile, urls, settleMs, timeout, wantLinks}) {
  stockProfile(profile);
  const browser = launch({bin: chrome, profile, args: ["--window-size=1440,900", "--lang=en-US"], timeout: 30000});
  const pages = [];
  try {
    const {cdp, on, evaluate} = browser;
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
    const sessions = new Set([page]);
    let requests = new Map(), loaded = false;
    const key = (s, id) => `${s}:${id}`;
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
      if (!sessions.has(s) || p.type === "Preflight") return;
      const k = key(s, p.requestId), prior = requests.get(k);
      requests.set(k, {url: p.request.url, type: p.type || "Other", main: s === page && p.type === "Document" && p.frameId === targetId,
        cookie: prior?.pending ? prior.cookie : null, body: p.request.postData ?? null, method: p.request.method, responded: false, status: null, error: null,
        ...(prior && !prior.pending ? {hop: prior} : {})});
    });
    on("Network.requestWillBeSentExtraInfo", (p, s) => {
      const header = Object.entries(p.headers || {}).find(([n]) => n.toLowerCase() === "cookie")?.[1];
      if (!header) return;
      const r = requests.get(key(s, p.requestId));
      if (r) r.cookie = header; else requests.set(key(s, p.requestId), {pending: true, cookie: header});
    });
    on("Network.responseReceived", (p, s) => { const r = requests.get(key(s, p.requestId)); if (r && !r.pending) { r.responded = true; r.status = p.response.status; } });
    on("Network.loadingFailed", (p, s) => { const r = requests.get(key(s, p.requestId)); if (r && !r.pending && !r.responded) r.error = p.errorText || "failed"; });
    on("Page.loadEventFired", (_, s) => { if (s === page) loaded = true; });
    await cdp("Network.enable", {maxPostDataSize: BODY_LIMIT}, page);
    await cdp("Page.enable", {}, page);
    await cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, page);
    for (const url of urls) {
      requests = new Map(); loaded = false;
      const started = Date.now();
      await cdp("Page.navigate", {url}, page).catch(() => {});
      while (!loaded && Date.now() - started < timeout) await sleep(100);
      await sleep(settleMs);
      let title = "", links = [];
      try { ({title} = await Promise.race([evaluate(page, "({title: document.title})"), sleep(3000).then(() => ({}))])); } catch {}
      if (wantLinks) { try { links = await Promise.race([evaluate(page, LINKS), sleep(5000).then(() => [])]) || []; } catch {} }
      const list = [];
      for (const r of requests.values()) { if (r.pending) continue; for (let h = r.hop; h; h = h.hop) list.push(h); list.push(r); }
      const main = list.filter((r) => r.main).at(-1);
      pages.push({url, refused: refusal(main, title), requests: list.filter((r) => /^https?:/.test(r.url)), links});
    }
  } finally {
    await browser.close();
  }
  return pages;
}

/** A request's shape with no values: the path with variable segments starred (lab/lib/realsites.mjs redactPath), the
 *  sorted query key names and top-level body keys. */
export function shapeOf(r) {
  let keys = [];
  try { keys = [...new Set([...new URL(r.url).searchParams.keys()])].sort().slice(0, 40); } catch {}
  let bodyKeys = [];
  if (typeof r.body === "string" && r.body && r.body.length <= BODY_LIMIT) {
    try { const j = JSON.parse(r.body); if (j && typeof j === "object" && !Array.isArray(j)) bodyKeys = Object.keys(j).sort().slice(0, 40); }
    catch { if (/^[^=&{}<>\s]{1,100}=/.test(r.body)) { try { bodyKeys = [...new Set(new URLSearchParams(r.body).keys())].sort().slice(0, 40); } catch {} } }
  }
  return {path: redactPath(r.url), keys, bodyKeys};
}

/** Visits recorded as Map obsKey -> Set of values, plus per-value where it went (for `shared`), plus request shapes. */
function record(store, site, pageIndex, pageUrl, requests) {
  const pageParty = siteOf(new URL(pageUrl).hostname);
  for (const r of requests) {
    let host;
    try { host = new URL(r.url).hostname.toLowerCase(); } catch { continue; }
    const party = siteOf(host) || host, third = !learner.related(pageParty, party);
    const shape = shapeOf(r), end = outcome(r);
    const sk = [site, pageIndex, host, r.type, r.method || "GET", shape.path, shape.keys.join("&"), shape.bodyKeys.join("&"), end].join("\u0001");
    const known = store.requests.get(sk);
    if (known) known.count++;
    else store.requests.set(sk, {site, page: pageIndex, host, party, third, type: r.type, method: r.method || "GET", ...shape, outcome: end,
      cookie: Boolean(r.cookie), count: 1});
    for (const t of tokensOf(r)) {
      const k = [site, pageIndex, host, t.surface, t.key].join("\u0001");
      let o = store.obs.get(k);
      if (!o) store.obs.set(k, o = {site, page: pageIndex, host, party, third, type: r.type, surface: t.surface, key: t.key, path: shape.path, values: new Set()});
      o.values.add(t.value);
      if (third) {
        const w = `${party}\u0001${t.value}`;
        if (!store.reach.has(w)) store.reach.set(w, new Set());
        store.reach.get(w).add(site);
      }
    }
  }
}

// Parts of a compound value ("MCMID|<id>|MCAID|NONE|<time>", "fb.1.<time>.<random>"): a stable id can sit next to a
// timestamp that changes on every visit.
const TOKEN_SPLIT = /[.|:,;&=\s/%]+/;
export const longTokens = (value) => value.split(TOKEN_SPLIT).filter((t) => t.length >= MIN_LEN);
const tokenSet = (values) => new Set([...values].flatMap(longTokens));

/** Label every value of A's first load against A's revisit and B's load. A value that changed between A's loads, or
 *  that B's value resembles, still counts as persistent when one of its parts of MIN_LEN or more characters came back in
 *  A's revisit and appears nowhere in B under the same key (`compound`). */
export function label(a1, a2, b1) {
  const rows = [];
  for (const [k, o] of a1.obs) {
    const again = a2.obs.get(k), other = b1.obs.get(k);
    const againTokens = again ? tokenSet(again.values) : null, otherTokens = other ? tokenSet(other.values) : null;
    const stablePart = (value) => Boolean(againTokens && otherTokens) && longTokens(value).some((t) => againTokens.has(t) && !otherTokens.has(t));
    for (const value of o.values) {
      let kind = "unlabelled", compound = false;
      if (again && again.values.has(value)) {
        if (other) {
          if (other.values.has(value)) kind = "constant";
          else if ([...other.values].some((v) => similarity(v, value) > SIMILAR)) { compound = stablePart(value); kind = compound ? "persistent" : "near"; }
          else kind = "persistent";
        }
      } else if (again) {
        compound = stablePart(value);
        kind = compound ? "persistent" : "ephemeral";
      }
      const reach = o.third ? (a1.reach.get(`${o.party}\u0001${value}`)?.size || 0) : 0;
      rows.push({o, value, kind, compound, shared: kind === "persistent" && reach >= 2});
    }
  }
  return rows;
}

function options(argv) {
  const o = {sites: [path.join(root, "lab/data/real-sites.json"), path.join(here, "sites.txt")], limit: 0, shards: 2, inner: 1,
    settle: 6000, timeout: 30000, chrome: DEFAULT_CHROME, out: null, minutes: 0};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], next = () => argv[++i];
    if (a === "--sites") o.sites = next().split(",");
    else if (a === "--limit") o.limit = Number(next());
    else if (a === "--shards") o.shards = Number(next());
    else if (a === "--inner") o.inner = Number(next());
    else if (a === "--settle") o.settle = Number(next());
    else if (a === "--chrome") o.chrome = next();
    else if (a === "--out") o.out = next();
    else if (a === "--minutes") o.minutes = Number(next());
    else throw new Error(`unknown option ${a}`);
  }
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
  return urls.filter((u) => { const p = siteOf(new URL(u).hostname); if (seen.has(p)) return false; seen.add(p); return true; });
}

async function main() {
  const o = options(process.argv.slice(2));
  const learnDir = process.env.EGRESS_GUARD_LEARN_DIR || path.join(os.homedir(), "Library/Application Support/egress-guard/learn");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const out = o.out || path.join(learnDir, "idcrawl", stamp);
  fs.mkdirSync(out, {recursive: true, mode: 0o700});
  const free = fs.statfsSync(out); if (free.bavail * free.bsize < 5e9) throw new Error("under 5 GB free: not crawling");
  let sites = readSites(o.sites);
  if (o.limit) sites = sites.slice(0, o.limit);
  const profiles = fs.mkdtempSync(path.join(os.tmpdir(), "eg-idcrawl-"));
  const log = (...m) => console.log(new Date().toISOString().slice(11, 19), ...m);
  log(`${sites.length} sites, ${o.shards} shards, inner ${o.inner}, out ${out}`);
  const shards = Array.from({length: o.shards}, (_, i) => sites.filter((_, j) => j % o.shards === i));
  const newStore = () => ({obs: new Map(), reach: new Map(), requests: new Map()});
  const runs = {A1: newStore(), A2: newStore(), B1: newStore()};
  const inner = new Map(), refused = {}, timing = {}, skipped = {}, firstPass = new Set();
  // With --minutes, the first pass gets half the time and the revisit the rest; a site not reached is skipped, never cut
  // off half way, so every Chrome closes cleanly.
  const begun = Date.now(), budget = o.minutes * 60000;
  const late = (name) => budget > 0 && Date.now() - begun > (name === "A1" ? budget / 2 : budget);
  const pass = async (name, profileOf, wantLinks) => {
    const started = Date.now();
    await Promise.all(shards.map(async (list, s) => {
      const profile = path.join(profiles, profileOf(s));
      fs.mkdirSync(profile, {recursive: true});
      for (const site of list) {
        if (late(name) || (name !== "A1" && !firstPass.has(site))) { skipped[name] = (skipped[name] || 0) + 1; continue; }
        if (name === "A1") firstPass.add(site);
        const urls = [site, ...(inner.get(site) ? [inner.get(site)] : [])];
        let pages = [];
        try { pages = await loadPages({chrome: o.chrome, profile, urls, settleMs: o.settle, timeout: o.timeout, wantLinks}); }
        catch (e) { refused[site] = {...refused[site], [name]: `error: ${e.message.slice(0, 80)}`}; continue; }
        if (wantLinks && o.inner && pages[0] && !pages[0].refused && !inner.has(site)) {
          const pick = pickInner(pages[0].links, site);
          if (pick) {
            inner.set(site, pick);
            try { pages.push(...await loadPages({chrome: o.chrome, profile, urls: [pick], settleMs: o.settle, timeout: o.timeout, wantLinks: false})); } catch {}
          }
        }
        pages.forEach((p, i) => {
          if (p.refused) { refused[site] = {...refused[site], [`${name}${i}`]: p.refused}; return; }
          record(runs[name], site, i, p.url, p.requests);
        });
      }
    }));
    timing[name] = Math.round((Date.now() - started) / 1000);
    log(`${name}: ${runs[name].obs.size} keys in ${timing[name]} s`);
  };
  try {
    await pass("A1", (s) => `A${s}`, true);
    await Promise.all([pass("A2", (s) => `A${s}`, false), pass("B1", (s) => `B${s}`, false)]);
  } finally {
    await removeProfile(profiles);
  }
  const secret = crypto.randomBytes(32);
  const rows = label(runs.A1, runs.A2, runs.B1);
  const kinds = {};
  const lines = rows.map(({o: ob, value, kind, compound, shared}) => {
    kinds[kind] = (kinds[kind] || 0) + 1;
    return JSON.stringify({site: ob.site, page: ob.page, host: ob.host, party: ob.party, third: ob.third, type: ob.type, surface: ob.surface,
      key: ob.key, kind, compound, shared, heur: heuristic({surface: ob.surface, key: ob.key, value}),
      heurLab: heuristicLab({surface: ob.surface, key: ob.key, value}, ob.path),
      h: crypto.createHmac("sha256", secret).update(value).digest("hex").slice(0, 16), len: value.length,
      f: idm.features(value, keyName(ob), ob.surface)});
  });
  fs.writeFileSync(path.join(out, "tokens.jsonl"), lines.join("\n") + "\n", {mode: 0o600});
  // Request shapes, no values: which identifier-carrying keys went with each (from the labels above).
  const persistent = new Set(rows.filter((r) => r.kind === "persistent").map(({o: ob}) => [ob.site, ob.page, ob.host, ob.surface, ob.key].join("\u0001")));
  const shapes = [];
  for (const [visit, st] of Object.entries(runs)) {
    for (const q of st.requests.values()) {
      const ids = [...q.keys.filter((k) => persistent.has([q.site, q.page, q.host, "query", k].join("\u0001"))).map((k) => `query ${k}`)];
      shapes.push(JSON.stringify({visit, ...q, ids}));
    }
  }
  fs.writeFileSync(path.join(out, "requests.jsonl"), shapes.join("\n") + "\n", {mode: 0o600});
  const meta = {date: stamp, sites: sites.length, shards: o.shards, inner: Object.fromEntries(inner), refused, skipped, timing, kinds,
    features: idm.FEATURES, rule: {minLen: MIN_LEN, similar: SIMILAR}};
  fs.writeFileSync(path.join(out, "run.json"), JSON.stringify(meta, null, 1), {mode: 0o600});
  log(`labels: ${JSON.stringify(kinds)}; refused ${Object.keys(refused).length}; wrote ${out}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) main().catch((e) => { console.error(e); process.exit(1); });
