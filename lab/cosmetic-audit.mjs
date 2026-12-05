#!/usr/bin/env node
// Standalone visual audit using the same disposable Chrome setup as the lab.
//   node lab/cosmetic-audit.mjs --out DIR --extension BEFORE/chrome --candidate AFTER/chrome
//   Add --seed-audit PRIOR/DIR to pin the public URLs and reference EasyList,
//   --screens N for the matched viewport window, --skip-refused to retain prior
//   all-arm access refusals, or --only-sites 1,2,... for a serialized batch.
// Separate --phase before and --phase after runs are also resumable.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {registerHooks, createRequire} from "node:module";
import {DEFAULT_CHROME, sleep, removeProfile, openAuditSession} from "./cosmetic/cdp.mjs";
import {reference} from "./cosmetic/reference.mjs";
import {detailLinks, installProbe, rejectConsent} from "./cosmetic/dom.mjs";
import {arms, comparison, lossFlags, matchedSample} from "./cosmetic/metrics.mjs";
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
const defaultSample = JSON.parse(fs.readFileSync(SAMPLE, "utf8"));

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
  const opt = {phase: "before", chrome: DEFAULT_CHROME, out: null, extension: null, candidate: null, first: 1, last: null, settle: 6500, screens: 8, jobs: 1, retry: false, priority: [], onlySites: null, seedAudit: null, skipRefused: false, warmArms: false};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--retry") { opt.retry = true; continue; }
    if (a === "--skip-refused") { opt.skipRefused = true; continue; }
    if (a === "--warm-arms") { opt.warmArms = true; continue; }
    const v = argv[++i]; if (v == null) throw new Error(`${a} needs a value`);
    if (["--out", "--extension", "--candidate", "--chrome", "--phase"].includes(a)) opt[a.slice(2)] = v;
    else if (["--first", "--last", "--settle", "--jobs", "--screens"].includes(a)) opt[a.slice(2)] = Number(v);
    else if (a === "--seed-audit") opt.seedAudit = path.resolve(v);
    else if (a === "--priority") opt.priority = v.split(",").map(Number);
    else if (a === "--only-sites") opt.onlySites = v.split(",").map(Number);
    else throw new Error(`unknown option ${a}`);
  }
  const seed = opt.seedAudit ? JSON.parse(fs.readFileSync(path.join(opt.seedAudit, "audit.json"), "utf8")) : null;
  const sample = seed ? {date: seed.sampleDate, sites: seed.sites.map(s => ({url: s.home.url, category: s.category}))} : defaultSample;
  opt.last ??= sample.sites.length;
  if (!opt.out || !opt.extension || !["before", "after"].includes(opt.phase) || !Number.isInteger(opt.first) || !Number.isInteger(opt.last) || opt.first < 1 || opt.last > sample.sites.length || opt.first > opt.last || !(opt.settle >= 1000 && opt.settle <= 15000) || !Number.isInteger(opt.screens) || opt.screens < 1 || opt.screens > 40 || opt.jobs !== 1) throw new Error("need --out DIR --extension DIR/chrome [--phase before|after] [--first N --last N] [--screens 1..40] [--seed-audit DIR] [--retry]");
  if (opt.skipRefused && !seed) throw new Error("--skip-refused requires a frozen prior audit");
  if (opt.priority.some(i => !Number.isInteger(i) || i < opt.first || i > opt.last)) throw new Error("priority site numbers must be in the selected range");
  if (opt.onlySites && opt.onlySites.some(i => !Number.isInteger(i) || i < opt.first || i > opt.last)) throw new Error("only-site numbers must be in the selected range");
  opt.out = path.resolve(opt.out); opt.extension = path.resolve(opt.extension);
  if (!fs.existsSync(path.join(opt.extension, "manifest.json"))) throw new Error("extension needs an unpacked Chrome build");
  if (opt.candidate) {
    opt.candidate = path.resolve(opt.candidate);
    if (opt.phase !== "before" || !fs.existsSync(path.join(opt.candidate, "manifest.json"))) throw new Error("--candidate must name an unpacked after build beside the before phase");
  }
  return {...opt, sample, seed};
}

function contentCheck(configs) {
  return lossFlags(configs).join(", ") || "no automatic loss flag";
}
export function writeTable(out, record) {
  const rows = [];
  const fields = ["status", "ads", "placeholders", "overlays", "placement_ads", "placement_gaps", "placement_overlays", "text", "composed_text", "main_text", "nav", "search", "sign_in", "cart", "bottom", "dismissed_prompt", "final_path"];
  const safe = v => String(v ?? "").replace(/[\t\r\n]/g, " ");
  rows.push(["site", "page", "url", "control_basis", "after_artifact", "round1_comparable", "round1_status", "matched_sample", ...arms.flatMap(a => fields.map(f => `${a}_${f}`)), "content_check", "visual_review"].join("\t"));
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
      return [c.visualIssue || (policyPending ? "cosmetic policy pending" : d.bottomReached ? "ok" : d.sampleComplete ? `sampled ${d.screenLimit} screens` : "scroll incomplete"), d.ad, d.placeholder, d.overlay, d.placements?.ad, d.placements?.placeholder, d.placements?.overlay, t.text, t.composedText, t.mainText, t.nav, t.search, t.signIn, t.cart, d.bottomReached ? "yes" : "no", d.consent || "", c.finalPath || ""];
    });
    const review = arms.flatMap(a => (p.configs[a]?.reviewNotes || []).map(n => `${a}: ${n}`)).join("; ");
    rows.push([new URL(s.home.url).hostname, type, p.url || "", basis, p.configs["standard-after"] && !p.configs["standard-after"].excluded ? p.configs["standard-after"].buildId || record.builds.after?.buildId : "", p.priorComparable == null ? "" : p.priorComparable ? "yes" : "no", p.priorStatus?.join(" / ") || "", matchedSample(p.configs) ? "yes" : "no", ...data, contentCheck(p.configs), review].map(safe).join("\t"));
  }
  fs.writeFileSync(path.join(out, "per-page.tsv"), rows.join("\n") + "\n", {mode: 0o600});
  const report = path.join(out, "audit.json"), tmp = `${report}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2) + "\n", {mode: 0o600}); fs.renameSync(tmp, report);
}

export async function inspectPage(browser, page, failures, ref, shotBase, discover, contentContexts, standard, checkRestore, screens) {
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
  let initialPolicy = await policyState();
  if (standard) for (let i = 0; i < 8 && (!initialPolicy.observed || !initialPolicy.ready || initialPolicy.pending); i++) {
    await sleep(500); initialPolicy = await policyState();
  }
  const photo = async key => {
    const r = await browser.cdp("Page.captureScreenshot", {format: "jpeg", quality: 65, captureBeyondViewport: false}, page);
    if (r.data) fs.writeFileSync(`${shotBase}-${key}.jpg`, Buffer.from(r.data, "base64"), {mode: 0o600});
  };
  if (!/^https?:/.test(href)) throw new Error("Page did not render a public HTTP(S) document");
  const props = ref.forPage(href);
  await photo("initial").catch(() => {});
  const consentActions = [];
  const dismissPrompt = async () => {
    const consent = await evalPage(`(${rejectConsent.toString()})()`);
    if (!consent || consentActions.some(c => c.kind === consent.kind && c.label === consent.label && Math.abs(c.x - consent.x) < 4 && Math.abs(c.y - consent.y) < 4)) return false;
    await browser.cdp("Input.dispatchMouseEvent", {type: "mousePressed", x: consent.x, y: consent.y, button: "left", clickCount: 1}, page);
    await browser.cdp("Input.dispatchMouseEvent", {type: "mouseReleased", x: consent.x, y: consent.y, button: "left", clickCount: 1}, page);
    consentActions.push(consent);
    await sleep(1800);
    return true;
  };
  for (let attempt = 0; attempt < 2; attempt++) if (!await dismissPrompt()) break;
  if (props.programs.length) {
    // Isolated, read-only measurement; evaluate the same frozen list program
    // even in plain Chrome or the pre-procedural Standard build.
    for (const name of ["selectors.js", "cosmetic-selectors.js"]) await evalPage(fs.readFileSync(new URL(`../browser/core/${name}`, import.meta.url), "utf8"));
  }
  await evalPage(`(${installProbe.toString()})(${JSON.stringify({...props, hosts: ref.hosts, failures: [...failures], viewportOnly: true})})`);
  const scan = () => evalPage(`__egCosmeticAudit.scan(${JSON.stringify([...failures])})`);
  const top = await scan();
  let detail = discover ? pickDetail(await evalPage(`(${detailLinks.toString()})()`), href, discover) : null;
  // All arms visit the same number of viewport steps. Infinite feeds and
  // virtual catalogs have meaningful bounded comparisons without pretending
  // to have a bottom. Never scroll a verification or access/consent wall.
  let prior = top, bottomReached = false, scrolls = 0;
  const captureScrolls = /(?:^|\.)msn\.com$/i.test(new URL(href).hostname);
  const obstructed = v => v.challenge || v.obstruction || (v.centerFrame?.covers && v.centerFrame.failed);
  for (; scrolls < screens - 1 && !obstructed(prior); scrolls++) {
    if (!prior.scrollLocked && prior.y + prior.viewport >= prior.height - 3) {
      await sleep(600);
      const state = await scan();
      if (state.height === prior.height && state.y + state.viewport >= state.height - 3) { bottomReached = true; prior = state; break; }
    }
    await evalPage(`scrollBy(0, Math.max(200, Math.floor(innerHeight * .88)))`);
    await sleep(550);
    let state = await scan();
    if ((state.scrollLocked || state.obstruction) && consentActions.length < 3 && !state.challenge) {
      await photo(`prompt-${scrolls + 1}`).catch(() => {});
      if (await dismissPrompt()) state = await scan();
    }
    if (captureScrolls) await photo(`scroll-${scrolls + 1}`).catch(() => {});
    if (scrolls === Math.floor((screens - 1) / 2)) await photo("middle").catch(() => {});
    if (state.y === prior.y && state.height === prior.height && state.y + state.viewport < state.height - 3) { prior = state; break; }
    prior = state;
  }
  const bottom = prior;
  if (discover && !detail) detail = pickDetail(await evalPage(`(${detailLinks.toString()})()`), href, discover);
  bottomReached = !bottom.scrollLocked && bottomReached && !obstructed(bottom);
  const sampleComplete = !obstructed(top) && !obstructed(bottom) && !bottom.scrollLocked && (bottomReached || scrolls === screens - 1);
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
  return {...summary, top, bottom, settledTop, bottomReached, sampleComplete, screenLimit: screens, scrolls, detail, initialPolicy, settledPolicy, cosmeticOff, consent: consentActions.map(c => `${c.kind}: ${c.label}`).join(", ") || null};
}

async function run() {
  const opt = args(process.argv.slice(2));
  const {sample, seed} = opt;
  fs.mkdirSync(opt.out, {recursive: true, mode: 0o700});
  const profileDir = path.join(opt.out, "profiles"), shots = path.join(opt.out, "shots");
  for (const dir of [profileDir, shots]) fs.mkdirSync(dir, {recursive: true, mode: 0o700});
  const frozen = path.join(opt.out, "easylist.txt"), file = path.join(opt.out, "audit.json");
  if (!fs.existsSync(frozen)) {
    if (opt.phase === "after") throw new Error("run baseline first");
    if (seed) fs.copyFileSync(path.join(opt.seedAudit, "easylist.txt"), frozen);
    else {
      const filters = path.join(process.env.EGRESS_GUARD_DATA || path.join(os.homedir(), "Library/Application Support/Egress Guard/data"), "browser-filters");
      const entry = readCachedFilter(filters, FILTER_LISTS.find(f => f.id === "easylist"));
      fs.writeFileSync(frozen, entry.body, {mode: 0o600});
    }
  }
  const ref = reference(fs.readFileSync(frozen, "utf8"));
  const build = path.resolve(opt.extension), afterBuild = opt.candidate || (opt.phase === "after" ? build : null);
  const record = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {
    schema: 3, screenLimit: opt.screens, warmArms: opt.warmArms, sampleDate: sample.date, started: new Date().toISOString(), builds: {}, sites: sample.sites.map((s, i) => ({category: s.category, home: {url: s.url, configs: {}}, detail: {url: seed?.sites[i].detail.url || null, configs: {}}}))};
  if (record.schema !== 3 || record.screenLimit !== opt.screens || Boolean(record.warmArms) !== opt.warmArms) throw new Error("Resume with the same bounded audit method, profile reuse and screen count");
  if (record.sampleDate !== sample.date || JSON.stringify(record.sites.map(s => s.home.url)) !== JSON.stringify(sample.sites.map(s => s.url))) throw new Error("baseline used another real-sites sample");
  if (seed?.schema === 1) {
    const prior = seed.sites.flatMap(s => [s.home, s.detail]).filter(p => matchedSample(p.configs));
    const counts = arm => ["ad", "placeholder", "overlay"].map(key => prior.reduce((n,p) => n + p.configs[arm].audit[key], 0));
    record.priorComparison = {pages: prior.length, before: counts("standard-before"), after: counts("standard-after"),
      gapIncreases: prior.flatMap(p => {
        const before = p.configs["standard-before"].audit.placeholder, after = p.configs["standard-after"].audit.placeholder;
        const reservations = (p.configs["standard-after"].audit.samples || []).filter(s=>s.type === "placeholder");
        const examples = reservations.slice(0, 3).map(s=>`${s.selector} (${s.width}×${s.height}px)`);
        return after > before ? [{url: p.url, before, after, examples}] : [];
      })};
    for (let i = 0; i < record.sites.length; i++) for (const type of ["home", "detail"]) {
      const p = record.sites[i][type], configs = seed.sites[i][type].configs;
      p.priorComparable = matchedSample(configs);
      p.priorStatus = arms.map(a => {
        const c = configs[a];
        return c?.refused || c?.error || c?.auditError || c?.visualIssue || (c?.audit?.bottomReached ? "ok" : "scroll or rendering incomplete");
      });
    }
  }
  else if (seed) for (let i = 0; i < record.sites.length; i++) for (const type of ["home", "detail"]) {
    // A previous round-two pilot can carry the pinned round-one sample when
    // its original artifact has been archived. Preserve only the prior
    // statuses actually carried by that pilot.
    const prior = seed.sites[i][type], p = record.sites[i][type];
    if (prior.priorComparable != null) p.priorComparable = prior.priorComparable;
    if (prior.priorStatus) p.priorStatus = prior.priorStatus;
    else if (arms.every(a=>prior.configs[a]?.excluded)) p.priorStatus = arms.map(a=>prior.configs[a].refused.replace(/^Prior access refusal: /,""));
    else if (prior.priorComparable === true) p.priorStatus = arms.map(()=>"ok");
    else if (prior.priorComparable === false) p.priorStatus = ["Round-one comparison incomplete; original artifact archived"];
  }
  record.measurementNote = `Normal headless Chrome, ${opt.warmArms ? "separate warm disposable profiles per arm, with a single active page" : "fresh test profile per site/arm, reused for home/detail"}. Up to ${opt.screens} viewport positions scanned; retained page candidates and independently marked placements. Visible reject/necessary-only cookie controls, already-applied GPC acknowledgements and the measured optional RT app/NPR station or donation notices can be dismissed through their explicit controls; screenshots retain these prompts. ${opt.skipRefused ? "All-arm prior HTTP/access refusals retained as excluded rows." : "All listed URLs attempted."}`;
  delete record.stopped;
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
  const accessRefusal = c => c?.excluded === true || /^(?:HTTP (?:401|402|403|404|429)|Visible bot-verification|a bot challenge|net::ERR_BLOCKED_BY_ADMINISTRATOR)/i.test(c?.refused || c?.visualIssue || "");
  if (seed && opt.skipRefused) for (let i = 0; i < record.sites.length; i++) for (const type of ["home", "detail"]) {
    const previous = seed.sites[i][type].configs, p = record.sites[i][type];
    if (arms.every(arm => accessRefusal(previous[arm]))) for (const arm of arms) {
      if (!p.configs[arm]) p.configs[arm] = previous[arm].excluded ? {...previous[arm]} : {refused: `Prior access refusal: ${previous[arm].refused || previous[arm].visualIssue}`, excluded: true};
    }
  }
  const failed = c => !c || (!c.excluded && !accessRefusal(c) && (c.error || c.auditError ||
    /^(?:net::ERR_|Document did not become interactive)/.test(c.refused || "") ||
    /^(?:Opaque or failed frame|No rendered page content)/.test(c.visualIssue || "") || (!c.refused && !c.visualIssue && !c.audit?.sampleComplete)));
  let failures = 0, stopping = false;
  for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => { record.stopped = `Interrupted by ${signal}`; stopping = true; });
  const needsVisit = (p, arm) => p.url && (!p.configs[arm] || (opt.retry && failed(p.configs[arm])));
  const visit = async (session, i, s, type, arm, settleMs) => {
    const p = s[type];
    if (stopping) return false;
    if (!needsVisit(p, arm)) return true;
    if (freeGB(opt.out) < 5) { record.stopped = "Under 5 GB free"; console.log(`Stopping: ${record.stopped}`); return false; }
    const shot = path.join(shots, `${String(i + 1).padStart(2, "0")}-${new URL(s.home.url).hostname.replace(/^www\./, "")}-${type}-${arm}`);
    let c;
    try {
      c = await session.visit(p.url,
        (browser, page, failedRequests, contentContexts) => inspectPage(browser, page, failedRequests, ref, shot, type === "home" ? s.category : null, contentContexts, arm !== "chrome", arm !== "chrome" ? settled => {
          const plain = p.configs.chrome?.audit?.settledTop;
          const before = p.configs["standard-before"]?.audit?.settledTop;
          // Prior screenshot concerns plus any large drop in comparable light
          // text or a visibly counted control. Flagged pages get an extra shot.
          return /(?:^|\.)(?:foxnews|weather|msn|yahoo|amazon|wunderground|epicurious|bonappetit|rottentomatoes)\.com$/.test(new URL(p.url).hostname) || !!plain &&
            ((plain.text > 500 && settled.text < .8 * plain.text) || ["nav", "search", "signIn", "cart", "forms"].some(k=>Math.max(plain[k] || 0, before?.[k] || 0) > settled[k]));
        } : null, opt.screens), settleMs);
      const {audit} = c;
      if (!c.refused && audit?.settledTop?.challenge) c.refused = "Visible bot-verification prompt";
      if (audit?.settledTop?.obstruction || audit?.top?.obstruction) c.visualIssue = audit.settledTop.obstruction || audit.top.obstruction;
      if (c.sameRoute === false || (c.finalHost && siteOf(c.finalHost) !== siteOf(new URL(p.url).hostname))) c.visualIssue ||= "Public URL redirected to another route";
      if (audit?.settledTop?.centerFrame?.covers && (audit.settledTop.centerFrame.failed || audit.settledTop.composedText < 200)) c.visualIssue = "Opaque or failed frame covers the viewport";
      if (audit?.settledTop && audit.settledTop.composedText === 0 && !audit.settledTop.nav && !audit.settledTop.headings && !audit.settledTop.articles) c.visualIssue ||= "No rendered page content";
    } catch (error) { c = {error: String(error.message || error).slice(0, 200)}; }
    if (arm !== "chrome") c.buildId = record.builds[arm === "standard-before" ? "before" : "after"].buildId;
    p.configs[arm] = c;
    failures = c.error ? failures + 1 : 0;
    writeTable(opt.out, record);
    console.log(`${i + 1}/${sample.sites.length} ${new URL(s.home.url).hostname} ${type} ${arm}: ${c.error || c.refused || c.auditError || `${c.audit.ad} ads, ${c.audit.placeholder} gaps, ${c.audit.overlay} overlays`}`);
    if (failures >= 3) { record.stopped = "Three consecutive browser/loader errors"; console.log(`Stopping: ${record.stopped}; resume with --retry`); return false; }
    return true;
  };
  const warmSessions = new Map();
  const closeSession = async handle => {
    if (!handle) return;
    try { if (handle.session) await handle.session.close(); }
    finally { if (!await removeProfile(handle.profile)) console.log("A closed audit profile could not yet be removed"); }
  };
  const oneSite = async i => {
    const s = record.sites[i], activeArms = opt.phase === "before" ? (i % 2 ? ["standard-before", "chrome"] : ["chrome", "standard-before"]) : ["standard-after"];
    // A site that previously failed hydration uses a longer, preselected
    // settle in every arm. The comparison conditions stay matched per site.
    const needsHydration = seed && ["home", "detail"].some(type => {
      const p = seed.sites[i][type];
      return (s[type].priorComparable === false && !arms.every(a=>accessRefusal(p.configs[a]))) || Object.values(p.configs).some(c => /hydration|rendering incomplete|virtual catalog|policy pending|failed-frame/i.test(c?.visualIssue || c?.refused || ""));
    });
    const settleMs = needsHydration ? Math.max(opt.settle, 12000) : opt.settle;
    if (s.settleMs != null && s.settleMs !== settleMs) throw new Error("Resume each site with its original settle time");
    s.settleMs = settleMs;
    if (opt.candidate) activeArms.push("standard-after");
    // Pinned round-one URLs need only one warm session per arm.
    const deferred = [];
    const runArm = async (arm, detailOnly = false) => {
      if ((detailOnly || !needsVisit(s.home, arm)) && !needsVisit(s.detail, arm)) return true;
      if (stopping || freeGB(opt.out) < 5) return false;
      let handle = warmSessions.get(arm);
      try {
        if (handle && !handle.session.reusable()) { warmSessions.delete(arm); await closeSession(handle); handle = null; }
        if (!handle) {
          handle = {profile: fs.mkdtempSync(path.join(profileDir, "site-"))};
          handle.session = await openAuditSession({chrome: opt.chrome, profile: handle.profile, extension: arm === "chrome" ? null : arm === "standard-after" ? afterBuild : build,
            level: arm === "chrome" ? null : "standard", settleMs});
          if (opt.warmArms) warmSessions.set(arm, handle);
        }
        if (!detailOnly && !await visit(handle.session, i, s, "home", arm, settleMs)) return false;
        if (!detailOnly && !s.detail.url && opt.phase === "before") s.detail.url = s.home.configs[arm]?.audit?.detail || null;
        if (!detailOnly && !s.detail.url) deferred.push(arm);
        if (!await visit(handle.session, i, s, "detail", arm, settleMs)) return false;
      } catch (error) {
        for (const type of ["home", "detail"]) if (needsVisit(s[type], arm)) s[type].configs[arm] = {error: String(error.message || error).slice(0, 200)};
        writeTable(opt.out, record);
        if (++failures >= 3) return false;
      } finally {
        if (!opt.warmArms || !handle?.session?.reusable()) { warmSessions.delete(arm); await closeSession(handle); }
      }
      return true;
    };
    for (const arm of activeArms) if (!await runArm(arm)) return false;
    for (const arm of deferred) if (s.detail.url && !s.detail.configs[arm] && !await runArm(arm, true)) return false;
    return true;
  };
  const order = [...new Set([...opt.priority, ...(opt.onlySites || Array.from({length: opt.last - opt.first + 1}, (_,i) => opt.first + i))])]
    .filter(i => !opt.onlySites || opt.onlySites.includes(i)).map(i=>i-1);
  let next = 0, unreachableSites = 0;
  // Site configurations remain sequential to keep their conditions similar.
  // Async-local inspection state keeps optional independent sites isolated.
  try {
    while (!stopping && next < order.length) {
      const i = order[next++], s = record.sites[i];
      const active = opt.phase === "after" ? ["standard-after"] : opt.candidate ? arms : ["chrome", "standard-before"];
      const pending = [s.home, s.detail].flatMap(p => active.filter(a => needsVisit(p, a)).map(a => [p, a]));
      if (!await oneSite(i)) { stopping = true; break; }
      if (!pending.length) continue;
      const transportFailure = ([p, a]) => /net::ERR_(?:CONNECTION_CLOSED|INTERNET_DISCONNECTED|PROXY_CONNECTION_FAILED|TUNNEL_CONNECTION_FAILED)/.test(p.configs[a]?.refused || p.configs[a]?.error || "");
      unreachableSites = pending.every(transportFailure) ? unreachableSites + 1 : 0;
      if (unreachableSites >= 2) {
        record.stopped = "Transport failed in every attempted arm on two consecutive sites";
        console.log(`Stopping: ${record.stopped}; resume with --retry after connectivity returns`);
        stopping = true;
      }
    }
  } finally { for (const handle of warmSessions.values()) await closeSession(handle); }
  writeTable(opt.out, record);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await run();
