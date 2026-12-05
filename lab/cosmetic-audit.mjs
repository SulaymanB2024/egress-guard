#!/usr/bin/env node
// Run separately from the real-sites lane, using its unchanged loader and Chrome setup.
//   node lab/cosmetic-audit.mjs --out DIR --extension DIR/chrome --phase before
//   node lab/cosmetic-audit.mjs --out DIR --extension DIR/chrome --phase after
//   node lab/cosmetic-audit.mjs --out DIR --extension BEFORE/chrome --candidate AFTER/chrome
// The before phase fixes the EasyList snapshot and exact detail URL; both phases are resumable.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {registerHooks, createRequire} from "node:module";
import {DEFAULT_CHROME, sleep, removeProfile, withInspection} from "./cosmetic/cdp.mjs";
import {reference} from "./cosmetic/reference.mjs";
import {detailLinks, installProbe} from "./cosmetic/dom.mjs";
import {arms, comparison, lossFlags} from "./cosmetic/metrics.mjs";
import {FILTER_LISTS, readCachedFilter} from "../scripts/build-browser.mjs";
const require = createRequire(import.meta.url);
const {siteOf} = require("../browser/core/hosts.js");

// The shared loader presently has no after-load callback. Redirect just its import of
// the existing CDP driver to an audit adapter; every other import/caller is unchanged.
// Scoped to this process, removed immediately after import, no shared file edits.
const real = new URL("./lib/realsites.mjs", import.meta.url).href;
const adapter = new URL("./cosmetic/cdp.mjs", import.meta.url).href;
const hooks = registerHooks({resolve(specifier, context, next) {
  if (context.parentURL === real && specifier === "../../tests/browser/cdp.mjs") return {url: adapter, shortCircuit: true};
  return next(specifier, context);
}});
const {loadRealSite, SAMPLE, freeGB} = await import(real);
hooks.deregister();
export {loadRealSite as loadAuditSite};
const sample = JSON.parse(fs.readFileSync(SAMPLE, "utf8"));

export function pickDetail(links, home, category) {
  const origin = new URL(home), party = siteOf(origin.hostname);
  const scored = [];
  for (const x of links || []) {
    let u; try { u = new URL(x.href); } catch { continue; }
    if (u.protocol !== "https:" || u.username || u.password || siteOf(u.hostname) !== party || !u.pathname || u.href === home) continue;
    const p = u.pathname, low = p.toLowerCase();
    if (/\/(?:login|signin|sign-in|register|account|cart|checkout|basket|subscribe|subscription|privacy|terms|help|support|about|contact|advertis(?:e|ing)|settings|search|jobs|careers|preferences|consent|accessibility)(?:\/|$)/.test(low) || /\.(?:pdf|zip|mp4|jpg|png|gif)$/.test(low)) continue;
    const publicQuery = u.hostname.endsWith("youtube.com") && p === "/watch" && /^[\w-]{11}$/.test(u.searchParams.get("v") || "") ? `?v=${u.searchParams.get("v")}` : "";
    u.search = publicQuery; u.hash = "";
    if (p === "/" || u.href === home) continue;
    const slug = p.split("/").filter(Boolean).at(-1) || "", parts = p.split("/").filter(Boolean).length;
    let signal = 0;
    if (category === "shopping") {
      if (/\/(?:dp|gp\/product|ip|p|pd|pdp|itm|item|listing|product|products|sku|site)\//i.test(p) && /\d/.test(p)) signal = 120;
      else if (/\/(?:product|products|listing|pdp|pd)\//i.test(p) && slug.length >= 10) signal = 95;
      else continue;
    } else if (category === "weather") {
      if (/\/(?:weather\/today|forecast|local|weather-forecast|hourly|10day|daily-weather-forecast|weather)\//i.test(p)) signal = 110;
      else if (slug.length >= 5 && parts >= 3) signal = 30;
      else continue;
    } else if (category === "social" || category === "video") {
      if (publicQuery || /\/(?:comments|post|posts|status|watch|video|videos|title|pin|shorts|questions|clips)\//i.test(p)) signal = 120;
      else if (parts >= 2 && slug.length >= 10) signal = 35;
      else continue;
    } else if (category === "reference") {
      if (/^\/wiki\/(?![^/]*:).+/.test(p)) signal = 115;
      else continue;
    } else {
      if (/\/(?:article|articles|story|stories|recipe|recipes|news\/article|id|read)\//i.test(p) || /\/20\d\d\/\d\d\//.test(p) || /\/ar-[a-z0-9]+$/i.test(p)) signal = 120;
      else if (slug.length >= 22 && (slug.match(/-/g) || []).length >= 2) signal = 90;
      else if (parts >= 2 && slug.length >= 14 && /\d/.test(slug)) signal = 55;
      else continue;
    }
    scored.push({href: u.href, score: signal + (x.main ? 12 : 0) + Math.min(x.text || 0, 100) / 10});
  }
  scored.sort((a, b) => b.score - a.score);
  // The Wikipedia entry is a language chooser, not a feed of article links.
  // Use one stable public article as its detail, never a login/private URL.
  return scored[0]?.href || (category === "reference" && party === "wikipedia.org" ? "https://en.wikipedia.org/wiki/Advertising" : null);
}

function args(argv) {
  const opt = {phase: "before", chrome: DEFAULT_CHROME, out: null, extension: null, candidate: null, first: 1, last: sample.sites.length, settle: 4500, jobs: 1, retry: false, priority: [], onlySites: null};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--retry") { opt.retry = true; continue; }
    const v = argv[++i]; if (v == null) throw new Error(`${a} needs a value`);
    if (["--out", "--extension", "--candidate", "--chrome", "--phase"].includes(a)) opt[a.slice(2)] = v;
    else if (["--first", "--last", "--settle", "--jobs"].includes(a)) opt[a.slice(2)] = Number(v);
    else if (a === "--priority") opt.priority = v.split(",").map(Number);
    else if (a === "--only-sites") opt.onlySites = v.split(",").map(Number);
    else throw new Error(`unknown option ${a}`);
  }
  if (!opt.out || !opt.extension || !["before", "after"].includes(opt.phase) || !Number.isInteger(opt.first) || !Number.isInteger(opt.last) || opt.first < 1 || opt.last > sample.sites.length || opt.first > opt.last || !(opt.settle >= 1000 && opt.settle <= 15000) || ![1,2].includes(opt.jobs)) throw new Error("need --out DIR --extension DIR/chrome [--phase before|after] [--first N --last N] [--jobs 1|2] [--retry]");
  if (opt.priority.some(i => !Number.isInteger(i) || i < opt.first || i > opt.last)) throw new Error("priority site numbers must be in the selected range");
  if (opt.onlySites && opt.onlySites.some(i => !Number.isInteger(i) || i < opt.first || i > opt.last)) throw new Error("only-site numbers must be in the selected range");
  opt.out = path.resolve(opt.out); opt.extension = path.resolve(opt.extension);
  if (!fs.existsSync(path.join(opt.extension, "manifest.json"))) throw new Error("extension needs an unpacked Chrome build");
  if (opt.candidate) {
    opt.candidate = path.resolve(opt.candidate);
    if (opt.phase !== "before" || !fs.existsSync(path.join(opt.candidate, "manifest.json"))) throw new Error("--candidate must name an unpacked after build beside the before phase");
  }
  return opt;
}

function contentCheck(configs) {
  return lossFlags(configs).join(", ") || "no automatic loss flag";
}
export function writeTable(out, record) {
  const rows = [];
  const fields = ["status", "ads", "placeholders", "overlays", "text", "composed_text", "main_text", "nav", "search", "sign_in", "cart", "bottom"];
  const safe = v => String(v ?? "").replace(/[\t\r\n]/g, " ");
  rows.push(["site", "page", "url", "control_basis", "after_artifact", ...arms.flatMap(a => fields.map(f => `${a}_${f}`)), "content_check", "visual_review"].join("\t"));
  for (const s of record.sites) for (const type of ["home", "detail"]) {
    const p = s[type];
    const {basis, metrics} = comparison(p.configs);
    const data = arms.flatMap((a,i) => {
      const c = p.configs[a];
      if (!c) return [p.url ? "not measured" : "no public detail found", ...Array(fields.length - 1).fill("")];
      const bad = c.error || c.refused || c.auditError;
      if (bad) return [bad, ...Array(fields.length - 1).fill("")];
      const d = c.audit, t = metrics[i];
      const policyPending = d.settledPolicy?.observed && (!d.settledPolicy.ready || d.settledPolicy.pending);
      return [c.visualIssue || (policyPending ? "cosmetic policy pending" : d.bottomReached ? "ok" : "scroll incomplete"), d.ad, d.placeholder, d.overlay, t.text, t.composedText, t.mainText, t.nav, t.search, t.signIn, t.cart, d.bottomReached ? "yes" : "no"];
    });
    const review = arms.flatMap(a => (p.configs[a]?.reviewNotes || []).map(n => `${a}: ${n}`)).join("; ");
    rows.push([new URL(s.home.url).hostname, type, p.url || "", basis, p.configs["standard-after"] ? p.configs["standard-after"].buildId || record.builds.after?.buildId : "", ...data, contentCheck(p.configs), review].map(safe).join("\t"));
  }
  fs.writeFileSync(path.join(out, "per-page.tsv"), rows.join("\n") + "\n", {mode: 0o600});
  const report = path.join(out, "audit.json"), tmp = `${report}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2) + "\n", {mode: 0o600}); fs.renameSync(tmp, report);
}

async function inspectPage(browser, page, failures, ref, shotBase, discover, contentContexts, standard, checkRestore) {
  const {frameTree} = await browser.cdp("Page.getFrameTree", {}, page);
  const {executionContextId} = await browser.cdp("Page.createIsolatedWorld", {frameId: frameTree.frame.id, worldName: "egress-cosmetic-audit"}, page);
  const evalPage = async expression => {
    const r = await browser.cdp("Runtime.evaluate", {expression, contextId: executionContextId, awaitPromise: true, returnByValue: true}, page);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text || "DOM probe failed");
    return r.result.value;
  };
  const href = await evalPage("location.href");
  let contentContext = null;
  const policyState = async () => {
    if (!standard) return null;
    const candidates = contentContext != null ? [contentContext] : (contentContexts || []).filter(c => c.frameId === frameTree.frame.id).map(c => c.id);
    for (const id of candidates) try {
      const r = await browser.cdp("Runtime.evaluate", {contextId: id, returnByValue: true,
        expression: "(()=>{const s=globalThis.__EGCosmetic?.status();return s?{observed:true,ready:!!s.site,on:!!s.generic?.on,pending:!!s.generic?.pending,workPending:!!s.workPending,hidden:s.hidden,error:s.generic?.error,limits:s.imported?.limits,shadowRoots:s.imported?.shadowRoots,shadowVisited:s.imported?.shadowVisited,protectedRules:s.protectedRules?.length,overbroadRules:s.overbroadRules?.length}: {observed:false}})()"}, page);
      if (r.result?.value?.observed) { contentContext = id; return r.result.value; }
    } catch {}
    return {observed: false};
  };
  const initialPolicy = await policyState();
  const photo = async key => {
    const r = await browser.cdp("Page.captureScreenshot", {format: "jpeg", quality: 65, captureBeyondViewport: false}, page);
    if (r.data) fs.writeFileSync(`${shotBase}-${key}.jpg`, Buffer.from(r.data, "base64"), {mode: 0o600});
  };
  await photo("initial").catch(() => {});
  if (!/^https?:/.test(href)) throw new Error("Page did not render a public HTTP(S) document");
  const props = ref.forPage(href);
  if (props.programs.length) {
    // Isolated, read-only measurement; evaluate the same frozen list program
    // even in plain Chrome or the pre-procedural Standard build.
    for (const name of ["selectors.js", "cosmetic-selectors.js"]) await evalPage(fs.readFileSync(new URL(`../browser/core/${name}`, import.meta.url), "utf8"));
  }
  await evalPage(`(${installProbe.toString()})(${JSON.stringify({...props, hosts: ref.hosts, failures: [...failures]})})`);
  const scan = () => evalPage(`__egCosmeticAudit.scan(${JSON.stringify([...failures])})`);
  const top = await scan();
  let detail = discover ? pickDetail(await evalPage(`(${detailLinks.toString()})()`), href, discover) : null;
  // Visit progressively so lazy ads have a chance to appear; scan all laid-out boxes at
  // intervals (including content below the fold). Infinite feeds are marked incomplete.
  let prior = top, bottomReached = false, stable = 0, scrolls = 0;
  for (; scrolls < 40; scrolls++) {
    const next = await evalPage(`(() => { scrollBy(0, Math.max(200, Math.floor(innerHeight * .88))); return true; })()`);
    if (!next) break;
    await sleep(180);
    const state = await evalPage("({y: Math.round(scrollY), height: document.scrollingElement?.scrollHeight || 0, viewport: innerHeight})");
    if ((scrolls + 1) % 6 === 0) await scan();
    if (state.y + state.viewport >= state.height - 3 && state.height === prior.height) stable++; else stable = 0;
    prior = state;
    if (stable >= 2) { bottomReached = true; break; }
  }
  if (!bottomReached) { await evalPage("scrollTo(0, document.scrollingElement?.scrollHeight || 0)"); await sleep(500); }
  await sleep(650);
  const bottom = await scan();
  if (discover && !detail) detail = pickDetail(await evalPage(`(${detailLinks.toString()})()`), href, discover);
  bottomReached = !bottom.scrollLocked && (bottomReached || (bottom.y + bottom.viewport >= bottom.height - 3 && bottom.height === prior.height));
  await photo("bottom").catch(() => {});
  // Return to the top for comparison after lazy hydration has had its chance.
  await evalPage("scrollTo(0, 0)"); await sleep(450);
  const settledTop = await scan();
  if (discover && !detail) detail = pickDetail(await evalPage(`(${detailLinks.toString()})()`), href, discover);
  await photo("top").catch(() => {});
  const summary = await evalPage("__egCosmeticAudit.summary()");
  const settledPolicy = await policyState();
  // A same-document diagnostic isolates automatic hiding from network/filter
  // differences and changing news feeds. The saved counts above are on Standard.
  // Use the companion's existing page-local switch in this disposable profile;
  // no consent, sign-in, navigation, network policy or owner setting changes.
  let cosmeticOff = null;
  if (checkRestore && settledPolicy?.observed && settledPolicy.ready && settledPolicy.on && !settledTop.challenge && !settledTop.centerFrame?.covers && checkRestore(settledTop)) {
    try {
      await browser.cdp("Runtime.evaluate", {contextId: contentContext, expression: "globalThis.__EGCosmetic.setGeneric(false); true", returnByValue: true}, page);
      let state;
      for (let i = 0; i < 6; i++) { await sleep(180); state = await policyState(); if (state.observed && !state.on && !state.pending) break; }
      if (state?.observed && !state.on && !state.pending) {
        cosmeticOff = {policy: state, view: await scan()}; await photo("cosmetic-off").catch(() => {});
      } else cosmeticOff = {unavailable: "Cosmetic switch did not settle"};
    } catch { cosmeticOff = {unavailable: "Cosmetic switch diagnostic unavailable"}; }
  }
  return {...summary, top, bottom, settledTop, bottomReached, scrolls, detail, initialPolicy, settledPolicy, cosmeticOff};
}

async function run() {
  const opt = args(process.argv.slice(2));
  fs.mkdirSync(opt.out, {recursive: true, mode: 0o700});
  const profileDir = path.join(opt.out, "profiles"), shots = path.join(opt.out, "shots");
  for (const dir of [profileDir, shots]) fs.mkdirSync(dir, {recursive: true, mode: 0o700});
  const frozen = path.join(opt.out, "easylist.txt"), file = path.join(opt.out, "audit.json");
  if (!fs.existsSync(frozen)) {
    if (opt.phase === "after") throw new Error("run baseline first");
    const filters = path.join(process.env.EGRESS_GUARD_DATA || path.join(os.homedir(), "Library/Application Support/Egress Guard/data"), "browser-filters");
    const entry = readCachedFilter(filters, FILTER_LISTS.find(f => f.id === "easylist"));
    fs.writeFileSync(frozen, entry.body, {mode: 0o600});
  }
  const ref = reference(fs.readFileSync(frozen, "utf8"));
  const build = path.resolve(opt.extension), afterBuild = opt.candidate || (opt.phase === "after" ? build : null);
  const record = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {
    schema: 1, sampleDate: sample.date, started: new Date().toISOString(), builds: {}, sites: sample.sites.map(s => ({category: s.category, home: {url: s.url, configs: {}}, detail: {url: null, configs: {}}}))};
  if (record.sampleDate !== sample.date || JSON.stringify(record.sites.map(s => s.home.url)) !== JSON.stringify(sample.sites.map(s => s.url))) throw new Error("baseline used another real-sites sample");
  const registerBuild = (arm, dir) => {
    const buildId = JSON.parse(fs.readFileSync(path.join(dir, "rules", "build.json"), "utf8")).build;
    const old = record.builds[arm];
    if (!buildId || old && (old.path !== dir || old.buildId && old.buildId !== buildId)) throw new Error(`resume ${arm} with its original packed build`);
    // The repository head executing this audit need not be the source of the
    // supplied frozen extension. Identify the actual packed artifact instead.
    record.builds[arm] = {path: dir, buildId};
  };
  registerBuild(opt.phase, build);
  if (afterBuild) registerBuild("after", afterBuild);
  const failed = c => !c || c.error || c.auditError || c.refused || !c.audit?.bottomReached;
  let failures = 0, stopping = false;
  for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => { stopping = true; });
  const visit = async (i, s, type, arm) => {
    const p = s[type];
    if (stopping) return false;
    if (!p.url || (p.configs[arm] && !(opt.retry && failed(p.configs[arm])))) return true;
    if (freeGB(opt.out) < 5) { console.log("Stopping: under 5 GB free"); return false; }
    const profile = fs.mkdtempSync(path.join(profileDir, "site-"));
    const shot = path.join(shots, `${String(i + 1).padStart(2, "0")}-${new URL(s.home.url).hostname.replace(/^www\./, "")}-${type}-${arm}`);
    let c;
    try {
      const {result, audit, auditError} = await withInspection(loadRealSite, {chrome: opt.chrome, profile, url: p.url, extension: arm === "chrome" ? null : arm === "standard-after" ? afterBuild : build, level: arm === "chrome" ? null : "standard", settleMs: opt.settle},
        (browser, page, failedRequests, contentContexts) => inspectPage(browser, page, failedRequests, ref, shot, type === "home" ? s.category : null, contentContexts, arm !== "chrome", arm === "standard-after" ? settled => {
          const plain = p.configs.chrome?.audit?.settledTop;
          const before = p.configs["standard-before"]?.audit?.settledTop;
          // Prior screenshot concerns plus any large drop in comparable light
          // text or a visibly counted control. Flagged pages get an extra shot.
          return /(?:^|\.)(?:foxnews|weather|msn|yahoo|amazon)\.com$/.test(new URL(p.url).hostname) || !!plain &&
            ((plain.text > 500 && settled.text < .8 * plain.text) || ["nav", "search", "signIn", "cart", "forms"].some(k=>Math.max(plain[k] || 0, before?.[k] || 0) > settled[k]));
        } : null));
      c = {status: result.status, finalHost: result.finalHost, refused: result.refused, loadMs: result.loadMs, view: result.view, audit, auditError};
      if (!c.refused && audit?.settledTop?.challenge) c.refused = "Visible bot-verification prompt";
      if (audit?.settledTop?.centerFrame?.covers && audit.settledTop.centerFrame.failed) c.visualIssue = "Failed frame covers the viewport";
    } catch (error) { c = {error: String(error.message || error).slice(0, 200)}; }
    finally { if (!await removeProfile(profile)) console.log("A closed audit profile could not yet be removed"); }
    p.configs[arm] = c;
    failures = c.error ? failures + 1 : 0;
    writeTable(opt.out, record);
    console.log(`${i + 1}/${sample.sites.length} ${new URL(s.home.url).hostname} ${type} ${arm}: ${c.error || c.refused || c.auditError || `${c.audit.ad} ads, ${c.audit.placeholder} gaps, ${c.audit.overlay} overlays`}`);
    if (failures >= 3) { console.log("Stopping: three consecutive browser/loader errors; resume with --retry"); return false; }
    return true;
  };
  const oneSite = async i => {
    const s = record.sites[i], arms = opt.phase === "before" ? (i % 2 ? ["standard-before", "chrome"] : ["chrome", "standard-before"]) : ["standard-after"];
    for (const arm of arms) if (!await visit(i, s, "home", arm)) return false;
    if (opt.phase === "before" && !s.detail.url) {
      const candidates = [s.home.configs.chrome, s.home.configs["standard-before"]];
      s.detail.url = candidates.find(c => c && !c.refused && !c.error && !c.auditError && c.audit?.detail)?.audit.detail || null;
      writeTable(opt.out, record);
    }
    if (opt.candidate && !await visit(i, s, "home", "standard-after")) return false;
    for (const arm of arms) if (!await visit(i, s, "detail", arm)) return false;
    if (opt.candidate && !await visit(i, s, "detail", "standard-after")) return false;
    return true;
  };
  const order = [...new Set([...opt.priority, ...(opt.onlySites || Array.from({length: opt.last - opt.first + 1}, (_,i) => opt.first + i))])]
    .filter(i => !opt.onlySites || opt.onlySites.includes(i)).map(i=>i-1);
  let next = 0;
  // Site configurations remain sequential to keep their conditions similar.
  // Async-local inspection state keeps optional independent sites isolated.
  await Promise.all(Array.from({length: opt.jobs}, async () => {
    while (!stopping && next < order.length) if (!await oneSite(order[next++])) stopping = true;
  }));
  writeTable(opt.out, record);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await run();
