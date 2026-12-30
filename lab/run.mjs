#!/usr/bin/env node
// Egress Guard evaluation lab: how trackable is a browser, with and without Egress Guard?
//
//   node lab/run.mjs                       build the companion from HEAD, run every configuration
//   node lab/run.mjs --configs chrome,standard --worktree
//   node lab/run.mjs --rerender               rebuild the report from the latest saved run
//   node lab/run.mjs --extension DIR --out r.json   as the privacy evaluation runner's "tracking" profile
//   node lab/run.mjs --cost-study --before PARENT/chrome [--extension CANDIDATE/chrome]   paired per-change work gate
//   node lab/run.mjs --cost-study --wall-clock [--before PARENT/chrome] [--max-rounds N]   quiet-window timing
//   node lab/run.mjs --real-sites [--sample FILE] [--hosts a.com,b.com] [--sites N] [--jobs 4] [--shots DIR] [--before DIR] [--resume FILE]
//                                             visits to the real sites in lab/data (home, two inner pages, home again)
//   node lab/run.mjs --adversaries [--adversary fppro,browserscan] [--profiles N]   public tracker pages: same ID? bot gate
//   node lab/run.mjs --behavior        input timing a page can measure, raw and through the macOS input shaper
//
// Everything is local: one loopback server plays every website and tracker (real tracker hostnames, so block
// lists apply), and each configuration gets disposable headless Chrome profiles. See lab/README.md.
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {startServer} from "./lib/server.mjs";
import {handleSite, handleFallback, lastHeaders, PUBLISHERS} from "./lib/site.mjs";
import {openBrowser} from "./lib/browser.mjs";
import {buildCompanion} from "./lib/companion.mjs";
import {ADVERSARIES, botGate, meetAdversary, reidentified, sectionShifts} from "./lib/adversary.mjs";
import {dnsBlocked} from "./lib/dns.mjs";
import {fingerprintScore, scorecard} from "./lib/score.mjs";
import {saveRun, previousSummary, diff, saveStudy, latestStudy, saveReal, latestReal, DEFAULT_DIR} from "./lib/results.mjs";
import {loadRealSite, referenceLists, freeGB, blockedHere, loadCause, SAMPLE} from "./lib/realsites.mjs";
import {renderReport} from "./lib/report.mjs";
import {nativeReport} from "./lib/native.mjs";
import {assertQuietWindow, costStudy} from "./lib/cost.mjs";
import {createSuite} from "./suite/engine.mjs";
import {TESTS} from "./suite/tests.mjs";
import {DEFAULT_CHROME, removeProfile} from "../tests/browser/support/cdp.mjs";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CACHE = path.join(REPO, ".cache", "lab");
const FEEDS = path.join(process.env.HOME, "Library/Application Support/Egress Guard/data");
// The ranked gaps the report tracks run over run: each names the suite cases (or score-card fact) that show it.
const FINDINGS = path.join(REPO, "lab", "data", "findings.json");
const findings = () => fs.existsSync(FINDINGS) ? JSON.parse(fs.readFileSync(FINDINGS, "utf8")).findings : [];

export const CONFIGS = {
  "chrome": {label: "Chrome", level: null},
  "dns": {label: "Chrome + DNS filter", level: null, dns: true},
  "relaxed": {label: "Egress Guard · Relaxed", level: "relaxed"},
  "standard": {label: "Egress Guard · Standard", level: "standard"},
  // A second companion build (--before DIR) loaded beside the current one, so a change is compared site by site under the
  // same conditions. Never part of the default set.
  "standard-before": {label: "Egress Guard · Standard, before", level: "standard", before: true},
  "standard+dns": {label: "Egress Guard · Standard + DNS filter", level: "standard", dns: true},
  "strict": {label: "Egress Guard · Strict", level: "strict"},
  "noscript": {label: "Egress Guard · No scripts", level: "noscript"},
  "isolated": {label: "Egress Guard · Isolated", level: "isolated"},
  "shield": {label: "Shield · native persona", level: null, shield: true},
  "standard+shield": {label: "Egress Guard · Standard + shield", level: "standard", shield: true},
  "blend": {label: "Egress Guard · Standard + blend", level: "standard", blend: true},
  "blend+shield": {label: "Egress Guard · Standard + blend + shield", level: "standard", blend: true, shield: true},
};
// Third parties on the page-load cost page (lib/site.mjs), for the DNS simulation.
const COST_PAGE_HOSTS = ["www.googletagmanager.com", "www.google-analytics.com", "connect.facebook.net", "www.facebook.com", "static.hotjar.com",
  "in.hotjar.com", "cdn.widgetly.test", "googleads.g.doubleclick.net", "ib.adnxs.com", "px.ads.linkedin.com"];

function parseArgs(argv) {
  const o = {configs: Object.keys(CONFIGS).filter((c) => !CONFIGS[c].before), before: null, resume: null, ref: "HEAD", worktree: false, chrome: DEFAULT_CHROME, loads: 20, profiles: 3, maxRounds: null, runs: DEFAULT_DIR, out: null, configsGiven: false, costStudy: false, wallClock: false,
    report: path.join(CACHE, "report.html"), only: null, extension: null, rerender: false, realSites: false, sites: 0, sample: null, hosts: null, settle: 6000, jobs: 1, shots: null, adversaries: false, adversaryNames: null, behavior: false};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], next = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === "--configs") { o.configs = next().split(","); o.configsGiven = true; }
    else if (a === "--ref") o.ref = next();
    else if (a === "--worktree") o.worktree = true;
    else if (a === "--extension") o.extension = path.resolve(next());
    else if (a === "--before") o.before = path.resolve(next());
    else if (a === "--resume") o.resume = path.resolve(next());
    else if (a === "--chrome") o.chrome = next();
    else if (a === "--loads") o.loads = Number(next());
    else if (a === "--profiles") o.profiles = Math.max(2, Number(next()));
    else if (a === "--max-rounds") o.maxRounds = Number(next());
    else if (a === "--runs") o.runs = path.resolve(next());
    else if (a === "--out") o.out = path.resolve(next());
    else if (a === "--report") o.report = path.resolve(next());
    else if (a === "--only") o.only = next();
    else if (a === "--rerender") o.rerender = true;
    else if (a === "--cost-study") o.costStudy = true;
    else if (a === "--wall-clock") o.wallClock = true;
    else if (a === "--real-sites") o.realSites = true;
    else if (a === "--adversaries") o.adversaries = true;
    else if (a === "--adversary") { o.adversaries = true; o.adversaryNames = next().split(","); }
    else if (a === "--behavior") o.behavior = true;
    else if (a === "--sites") o.sites = Number(next());
    else if (a === "--sample") o.sample = path.resolve(next());
    else if (a === "--hosts") o.hosts = next().split(",");
    else if (a === "--jobs") o.jobs = Math.min(6, Math.max(1, Number(next())));
    else if (a === "--shots") o.shots = path.resolve(next());
    else if (a === "--settle") o.settle = Number(next());
    else if (a === "-h" || a === "--help") { console.log(fs.readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").slice(1, 13).join("\n").replace(/^\/\/ ?/gm, "")); process.exit(0); }
    else throw new Error(`unknown argument ${a}`);
  }
  if (o.out && fs.existsSync(o.out)) throw new Error(`${o.out} already exists; --out writes a new file`);
  if ((o.costStudy || o.realSites) && !o.configsGiven) o.configs = o.before && o.realSites ? ["chrome", "standard-before", "standard"] : ["chrome", "standard"];
  if (o.wallClock && !o.costStudy) throw new Error("--wall-clock requires --cost-study");
  if (o.costStudy) {
    if (o.before && !o.configsGiven) o.configs = ["standard-before", "standard"];
    if (o.before && (o.configs.length !== 2 || !o.configs.includes("standard-before") || !o.configs.includes("standard"))) {
      throw new Error("Paired cost studies compare standard-before (parent) and standard (candidate)");
    }
    o.costMode = o.before && !o.wallClock ? "work" : "wall-clock";
    o.maxRounds ??= o.costMode === "work" ? 60 : 300;
    if (!Number.isInteger(o.maxRounds) || o.maxRounds < 30) throw new Error("Cost study requires --max-rounds of at least 30");
    if (new Set(o.configs).size !== o.configs.length || o.configs.length < 2) throw new Error("Cost study needs distinct comparison arms");
  }
  if (o.adversaries && !o.configsGiven) o.configs = ["chrome", "standard", "shield"];
  for (const c of o.configs) if (!CONFIGS[c]) throw new Error(`unknown configuration ${c}; choose from ${Object.keys(CONFIGS).join(", ")}`);
  if (o.configs.some((c) => CONFIGS[c].before) && !(o.before && (o.realSites || o.costStudy))) throw new Error("standard-before needs --before DIR with --real-sites or --cost-study");
  for (const n of o.adversaryNames || []) if (!ADVERSARIES[n]) throw new Error(`unknown adversary ${n}; choose from ${Object.keys(ADVERSARIES).join(", ")}`);
  return o;
}

const siteOf = (host) => host.split(".").slice(-2).join(".");

async function fingerprintAt(browser, host) {
  const result = await browser.visit(`https://${host}/lab/fp`);
  const headers = lastHeaders.get(host) || {};
  if (!result || !result.attributes) return {attributes: {...headers}, lies: [], ran: false};
  return {attributes: {...headers, ...result.attributes}, lies: result.lies, realms: result.realms, errors: result.errors, ran: true};
}

async function runConfig(name, options, shared) {
  const cfg = CONFIGS[name];
  const base = {chrome: options.chrome, port: shared.server.port, spki: shared.server.spki, extension: cfg.level ? shared.extension : null,
    level: cfg.level, sites: shared.sites, blockedHosts: cfg.dns ? shared.dnsBlocked : [], shield: Boolean(cfg.shield), blend: Boolean(cfg.blend)};
  // Profile 0 carries the suite and the restart; every profile visits every publisher, for the linkability grid.
  const profiles = Array.from({length: options.profiles}, () => fs.mkdtempSync(path.join(CACHE, "profile-")));
  const obs = {}, suite = [], grid = [];
  let cost = [], lies = [], realms = null, chrome = null, scriptsRan = true;
  try {
    let browser = await openBrowser({...base, profile: profiles[0]});
    try {
      chrome = (await browser.version()).product;
      const first = await fingerprintAt(browser, PUBLISHERS[0]);
      obs.first = first.attributes; lies = first.lies; realms = first.realms; scriptsRan = first.ran;
      obs.reload = (await fingerprintAt(browser, PUBLISHERS[0])).attributes;
      const other = await fingerprintAt(browser, PUBLISHERS[1]);
      obs.otherSite = other.attributes;
      grid.push({profile: 0, site: PUBLISHERS[0], ran: first.ran, attributes: obs.first}, {profile: 0, site: PUBLISHERS[1], ran: other.ran, attributes: obs.otherSite});
      for (const c of shared.suite.cases) {
        if (options.only && !c.id.startsWith(options.only)) continue;
        shared.suite.begin(c);
        let index = 0, outcome = {};
        for (const step of shared.suite.journey(c)) {
          if (step.clear) { await browser.clearSiteData(shared.suite.origins(c), step.clear); continue; }
          shared.suite.step(index++, step.site);
          outcome = await browser.visit(step.visit, {until: step.until});
        }
        suite.push(shared.suite.finish(outcome));
      }
      cost = await browser.loadCost(`https://${PUBLISHERS[0]}/lab/load`, options.loads);
      await browser.restart();
      obs.restart = (await fingerprintAt(browser, PUBLISHERS[0])).attributes;
    } finally { await browser.close(); }
    for (let p = 1; p < profiles.length; p++) {
      browser = await openBrowser({...base, profile: profiles[p]});
      try {
        for (const site of PUBLISHERS) {
          // A visit whose collector did not finish where scripts do run is a failed measurement, not protection: retry once.
          let seen = await fingerprintAt(browser, site);
          if (!seen.ran && scriptsRan) seen = await fingerprintAt(browser, site);
          grid.push({profile: p, site, ran: seen.ran, attributes: seen.attributes});
        }
      } finally { await browser.close(); }
    }
    obs.freshProfile = grid.find((g) => g.profile === 1 && g.site === PUBLISHERS[0])?.attributes;
    obs.grid = grid;
  } finally {
    for (const p of profiles) await removeProfile(p);
  }
  const detail = fingerprintScore({...obs, lies});
  return {label: cfg.label, chrome, scriptsRan, observations: obs, realms, suite, cost, detail, card: scorecard({fingerprint: {...obs, lies}, suite, cost})};
}

function printCards(run) {
  const rows = Object.entries(run.configs).map(([name, c]) => c.card ? [
    name, `${c.card.fingerprint.bits} bits`, c.card.fingerprint.linksSites ? "yes" : "no", c.card.fingerprint.linksProfiles ? "yes" : "no",
    String(c.card.fingerprint.lies), `${c.card.tracking.tracked}/${c.card.tracking.testable}`, `${c.card.cost.loadMs ?? "-"} ms`, String(c.card.cost.blocked ?? "-"),
  ] : [name, `error: ${c.error}`]);
  const head = ["configuration", "fingerprint", "links A↔B", "links profiles", "lies", "tracked", "page load", "blocked"];
  const width = head.map((h, i) => Math.max(h.length, ...rows.map((r) => (r[i] || "").length)));
  for (const r of [head, ...rows]) console.log(r.map((cell, i) => (cell || "").padEnd(width[i])).join("  "));
}

/** Open the exact artifacts in separate profiles and interleave paired cold loads. */
async function runCostStudy(options, shared, log) {
  const arms = {}, profiles = [];
  const checkSafety = () => { if (freeGB(CACHE) < 5) throw new Error("Under 5 GB free; cost study stopped"); };
  try {
    for (const name of options.configs) {
      checkSafety();
      if (options.costMode === "wall-clock") assertQuietWindow();
      const cfg = CONFIGS[name], profile = fs.mkdtempSync(path.join(CACHE, "profile-"));
      profiles.push(profile);
      arms[name] = await openBrowser({chrome: options.chrome, profile, port: shared.server.port, spki: shared.server.spki, extension: cfg.level ? (cfg.before ? options.before : shared.extension) : null,
        level: cfg.level, sites: shared.sites, blockedHosts: cfg.dns ? shared.dnsBlocked : [], blend: Boolean(cfg.blend), measureCost: true});
    }
    const pages = {trackers: `https://${PUBLISHERS[0]}/lab/load`, clean: `https://${PUBLISHERS[0]}/lab/load-clean`};
    const study = await costStudy(arms, pages, {mode: options.costMode, base: options.before ? "standard-before" : options.configs[0], max: options.maxRounds, checkSafety,
      onRound: (n, all) => log(`cost study: round ${n}, ${all.filter((i) => i.precise).length}/${all.length} intervals within their width limits`)});
    return {...study, pairedBuilds: Boolean(options.before), parent: options.before, candidate: shared.extension,
      labels: Object.fromEntries(options.configs.map((n) => [n, CONFIGS[n].label])), chrome: (await Object.values(arms)[0].version()).product};
  } finally {
    for (const arm of Object.values(arms)) await arm.close().catch(() => {});
    for (const p of profiles) await removeProfile(p);
  }
}

function rerender(options) {
  const latest = previousSummary(options.runs);
  if (!latest) throw new Error(`no saved runs under ${options.runs}`);
  const stamp = latest.started.replace(/[:.]/g, "-");
  const before = previousSummary(options.runs, stamp);
  fs.writeFileSync(options.report, renderReport(latest, diff(before, latest), findings(), before, latestStudy(options.runs), latestReal(options.runs)));
  console.log(`lab: report: ${options.report}`);
  return 0;
}

// Below this much free disk the real-sites run stops (each profile is deleted as soon as its site is done).
const MIN_FREE_GB = 5;

/** One visit to each sample site per configuration (home page, two inner pages, home again), alternating which goes
 *  first, in a fresh profile deleted right after. The configurations visit the same inner pages. A page that fails to
 *  load for a reason that may pass is tried once more. */
async function runRealSites(options, extension, source, log) {
  const sample = JSON.parse(fs.readFileSync(options.sample || SAMPLE, "utf8"));
  const wanted = options.hosts ? sample.sites.filter((s) => options.hosts.includes(new URL(s.url).hostname.replace(/^www\./, ""))) : sample.sites;
  const sites = options.sites ? wanted.slice(0, options.sites) : wanted;
  const record = {schema: 2, journey: true, started: new Date().toISOString(), source, chrome: null, settleMs: options.settle,
    sample: {date: sample.date, sites: options.hosts ? sites.length : sample.sites.length}, sites: [], stopped: null, ...(options.before ? {before: options.before} : {})};
  if (options.shots) fs.mkdirSync(options.shots, {recursive: true, mode: 0o700});
  const done = new Array(sites.length), leftovers = [];
  // A run that stopped (disk) is finished later: sites an earlier record holds in every configuration are kept as they
  // are, from the same build only.
  if (options.resume) {
    const earlier = JSON.parse(fs.readFileSync(options.resume, "utf8"));
    if (JSON.stringify(earlier.source) !== JSON.stringify(source) || earlier.before !== record.before) throw new Error("--resume needs the same builds as the earlier run");
    sites.forEach((site, i) => {
      const had = earlier.sites.find((s) => s.url === site.url);
      if (had && options.configs.every((n) => had.configs[n] && !had.configs[n].error)) done[i] = had;
    });
    record.chrome = earlier.chrome;
    record.resumed = path.basename(options.resume);
    log(`resuming: ${done.filter(Boolean).length} of ${sites.length} sites kept from ${record.resumed}`);
  }
  let next = 0;
  const load = async (site, i, name, inner) => {
    const profile = fs.mkdtempSync(path.join(CACHE, "real-"));
    try {
      const cfg = CONFIGS[name];
      const shot = options.shots ? path.join(options.shots, `${String(i + 1).padStart(3, "0")}-${new URL(site.url).hostname.replace(/^www\./, "")}-${name}.jpg`) : null;
      const result = await loadRealSite({chrome: options.chrome, profile, url: site.url, extension: cfg.level ? cfg.before ? options.before : extension : null, level: cfg.level, settleMs: options.settle, shot, journey: true, differential: true, inner});
      record.chrome ||= result.chrome;
      delete result.chrome;
      return result;
    } catch (error) {
      return {error: String(error.message || error).slice(0, 200)};
    } finally {
      if (!await removeProfile(profile)) leftovers.push(profile);
    }
  };
  const one = async (i) => {
    const site = sites[i], entry = {url: site.url, category: site.category, configs: {}};
    const here = await blockedHere(new URL(site.url).hostname);
    let inner = null;
    for (const name of i % 2 ? [...options.configs].reverse() : options.configs) {
      let result = await load(site, i, name, inner);
      const why = result.error || result.refused;
      if (why && !here && !/^HTTP |bot challenge/.test(why)) result = {...await load(site, i, name, inner), retried: true};
      if (result.inner?.length) inner ||= result.inner;
      delete result.inner;
      entry.configs[name] = result;
    }
    const failures = Object.values(entry.configs).map((c) => c.error || c.refused).filter(Boolean);
    if (failures.length) entry.cause = loadCause(failures, here);
    done[i] = entry;
    const brief = (c) => !c ? "–" : c.error ? "error" : c.refused ? `refused (${c.refused})` : `${Object.values(c.hosts).filter((h) => h.third).reduce((n, h) => n + h.reached, 0)} third-party reached`;
    log(`${i + 1}/${sites.length} ${site.url}: ${options.configs.map((n) => `${n} ${brief(entry.configs[n])}`).join(", ")}; ${freeGB(CACHE)} GB free`);
    // Kept as it goes, so a run cut short can be resumed.
    fs.writeFileSync(path.join(CACHE, "real-partial.json"), JSON.stringify({...record, sites: done.filter(Boolean)}), {mode: 0o600});
  };
  // `jobs` sites at a time; each site's configurations run one after another, so they see the same conditions.
  await Promise.all(Array.from({length: options.jobs}, async () => {
    while (next < sites.length && !record.stopped) {
      if (done[next]) { next++; continue; }
      const free = freeGB(CACHE);
      if (free < MIN_FREE_GB) { record.stopped = `free disk space fell to ${free} GB`; log(`stopping: ${record.stopped}`); break; }
      await one(next++);
    }
  }));
  for (const profile of leftovers) if (!await removeProfile(profile)) log(`could not delete the throwaway profile ${profile}`);
  record.sites = done.filter(Boolean);
  const hosts = [...new Set(record.sites.flatMap((s) => Object.values(s.configs).flatMap((c) => Object.keys(c.hosts || {}))))];
  record.reference = referenceLists(hosts, FEEDS);
  const file = saveReal(record, options.runs);
  log(`saved ${file}`);
  if (previousSummary(options.runs)) rerender(options);
  return record.stopped ? 1 : 0;
}

/**
 * Each public tracker page, in fresh profiles of each configuration: whether it gave every profile the same ID (clearing
 * everything did not make the visitor new), what it caught, and the anonymity gate (botGate): no configuration may look
 * less like an honest browser than plain Chrome. Pages run side by side, each one's profiles in turn. Records go to the
 * private runs folder; the run exits 2 when the gate fails.
 */
async function runAdversaries(options, extension, log) {
  const names = options.adversaryNames || Object.keys(ADVERSARIES);
  const configs = options.configs.includes("chrome") ? options.configs : ["chrome", ...options.configs];
  const record = {schema: 1, started: new Date().toISOString(), profiles: options.profiles, results: {}};
  await Promise.all(names.map(async (name) => {
    record.results[name] = {};
    for (const config of configs) {
      const cfg = CONFIGS[config], loads = [];
      for (let i = 0; i < options.profiles; i++) {
        loads.push(await meetAdversary({chrome: options.chrome, cacheDir: CACHE, name, extension: cfg.level ? extension : null, level: cfg.level, shield: Boolean(cfg.shield), blend: Boolean(cfg.blend)}));
      }
      const verdict = reidentified(loads);
      record.results[name][config] = {...verdict, each: loads};
      const said = loads.map((l) => l.error ? "error" : JSON.stringify(ADVERSARIES[name].signals(l))).join(" / ");
      const ids = verdict.ids ? (verdict.same ? "same ID in every fresh profile" : `${verdict.ids} IDs in ${verdict.profiles} fresh profiles`) : "no ID";
      log(`${name} ${config}: ${ids}; ${said}`);
    }
    const byConfig = Object.fromEntries(Object.entries(record.results[name]).map(([config, r]) => [config, r.each]));
    const shifts = sectionShifts(byConfig);
    if (Object.values(shifts).some((r) => r.varies.length + r.changed.length + r.same.length)) {
      record.sections = {...record.sections, [name]: shifts};
      for (const [config, r] of Object.entries(shifts)) {
        log(`${name} ${config} sections: ${r.same.length + r.changed.length} stable in every fresh profile` +
            `${r.changed.length ? ` (${r.changed.length} not Chrome's: ${r.changed.join(", ")})` : ""}; ${r.varies.length} vary${r.varies.length ? `: ${r.varies.join(", ")}` : ""}`);
      }
    }
  }));
  record.gate = botGate(record.results);
  log(record.gate.passed ? "gate: no configuration looks less honest than Chrome" : `gate FAILED: ${JSON.stringify(record.gate.failures)}`);
  if (record.gate.skipped.length) log(`gate: no Chrome baseline from ${record.gate.skipped.join(", ")}`);
  const file = path.join(options.runs, "runs", `${record.started.replace(/[:.]/g, "-")}.adversary.json`);
  fs.mkdirSync(path.dirname(file), {recursive: true});
  fs.writeFileSync(file, JSON.stringify(record, null, 1), {mode: 0o600});
  log(`saved ${file}`);
  return record.gate.passed ? 0 : 2;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  fs.mkdirSync(CACHE, {recursive: true});
  if (options.rerender) return rerender(options);
  if (options.behavior) return (await import("./behavior/run.mjs")).runBehavior({chrome: options.chrome, out: path.join(CACHE, "behavior")});
  const log = (m) => console.log(`lab: ${m}`);
  if (options.costStudy) {
    if (options.costMode === "wall-clock") assertQuietWindow();
    if (freeGB(CACHE) < 5) throw new Error("Under 5 GB free; cost study stopped");
    log(`cost study mode: ${options.costMode}${options.before ? " (Standard parent/candidate)" : " (configuration baseline)"}`);
  }
  const needsCompanion = options.configs.some((c) => CONFIGS[c].level);
  let extension = options.extension, source = {commit: "none", dirty: null, extension: options.extension || null};
  if (needsCompanion && !extension) {
    const built = buildCompanion({repo: REPO, ref: options.ref, worktree: options.worktree, cacheDir: CACHE, log});
    extension = built.chrome; source = built.source;
  } else if (!extension) {
    source.commit = (await import("node:child_process")).execFileSync("git", ["-C", REPO, "rev-parse", "HEAD"], {encoding: "utf8"}).trim();
  }
  if (options.realSites) return runRealSites(options, extension, source, log);
  if (options.adversaries) return runAdversaries(options, extension, log);
  const suite = createSuite(TESTS);
  const hosts = [...new Set([...suite.cases.flatMap((c) => [c.host, c.partner, c.site, c.siteB, ...(c.hosts || [])]), ...COST_PAGE_HOSTS, ...PUBLISHERS].filter(Boolean))];
  const shared = {
    extension, suite,
    sites: [...new Set([...PUBLISHERS, ...hosts.filter((h) => suite.cases.some((c) => c.site === h))].map(siteOf))],
    dnsBlocked: options.configs.some((c) => CONFIGS[c].dns) ? dnsBlocked(hosts, FEEDS) : [],
  };
  if (shared.dnsBlocked === null) {
    if (options.configsGiven) throw new Error(`DNS filter lists not found under ${FEEDS}; leave out the dns configurations`);
    log(`DNS filter lists not found under ${FEEDS}; skipping the dns configurations`);
    options.configs = options.configs.filter((c) => !CONFIGS[c].dns);
    shared.dnsBlocked = [];
  }
  const trace = process.env.LAB_TRACE ? (req, url) => console.log(`  ${req.method} ${url.href} ${req.headers["if-none-match"] ? "INM=" + req.headers["if-none-match"] : ""}`) : () => {};
  shared.server = await startServer({certDir: path.join(CACHE, "cert"), handle: (req, res, url) => { trace(req, url); return suite.handle(req, res, url) || handleSite(req, res, url) || handleFallback(req, res, url); }});
  if (options.costStudy) {
    let study;
    const started = new Date().toISOString();
    try { study = await runCostStudy(options, shared, log); } finally { await shared.server.close(); }
    const file = saveStudy({started, source, study}, options.runs);
    const format = (v) => Number.isFinite(v) ? v.toFixed(2) : "unavailable";
    const interval = (d, unit) => `${format(d.difference)} ${unit} (95% CI ${format(d.low)} to ${format(d.high)})`;
    for (const [arm, pages] of Object.entries(study.arms)) for (const [page, i] of Object.entries(pages)) log(`${arm} ${page}: median ${i.median} ms (95% CI ${i.low} to ${i.high}, n ${i.n}, sent ${i.sent}, blocked ${i.blocked})`);
    if (study.mode === "work") log("elapsed times below are diagnostic; only thread CPU, retained heap and structural budgets qualify this gate");
    for (const [arm, pages] of Object.entries(study.overhead)) for (const [page, d] of Object.entries(pages)) {
      const wall = study.gate.comparisons[arm][page].wallClock;
      log(`${arm} over ${study.base} on ${page}: paired wall-clock HL ${interval(d, "ms")}${wall ? ` ${wall.passed ? "PASS" : "FAIL"}` : ""}`);
      if (study.mode === "work") for (const [metric, work] of Object.entries(study.workOverhead[arm][page])) {
        const decision = study.gate.comparisons[arm][page][metric];
        log(`  ${metric}: ${interval(work, metric === "JSHeapUsedSize" ? "bytes" : "ms")}${decision ? ` ${decision.passed ? "PASS" : "FAIL"}` : ""}`);
      }
    }
    for (const [arm, snapshots] of Object.entries(study.gate.structure)) for (const [point, metrics] of Object.entries(snapshots)) {
      for (const [metric, m] of Object.entries(metrics)) log(`${arm} ${point} ${metric}: ${m.parent} → ${m.candidate} (growth limit ${m.limit}) ${m.passed ? "PASS" : "FAIL"}`);
    }
    log(`host 1-minute load during samples: ${format(study.hostLoad.min)} to ${format(study.hostLoad.max)} (${study.hostLoad.cores} cores; quiet limit ${study.hostLoad.limit})`);
    log(`${study.gate.passed ? "PASS" : "FAIL"}: ${study.converged ? "converged" : "did NOT converge"} after ${study.rounds} rounds; saved ${file}`);
    if (!study.pairedBuilds && previousSummary(options.runs)) rerender(options);
    return study.gate.passed ? 0 : 1;
  }
  const run = {schema: 1, started: new Date().toISOString(), source, chrome: null, dnsBlocked: shared.dnsBlocked, configs: {}};
  try {
    for (const name of options.configs) {
      const t0 = Date.now();
      try {
        run.configs[name] = await runConfig(name, options, shared);
        run.chrome ||= run.configs[name].chrome;
        log(`${name}: done in ${Math.round((Date.now() - t0) / 1000)} s`);
      } catch (error) {
        run.configs[name] = {label: CONFIGS[name].label, error: error.message, suite: [], detail: {}, observations: {}};
        log(`${name}: FAILED ${error.message}`);
      }
    }
  } finally { await shared.server.close(); }
  const {file, summary} = saveRun(run, options.runs);
  const before = previousSummary(options.runs, path.basename(file, ".json") + ".summary.json");
  const changes = diff(before, summary);
  fs.writeFileSync(options.report, renderReport(summary, changes, findings(), before, latestStudy(options.runs), latestReal(options.runs)));
  if (options.out) fs.writeFileSync(options.out, JSON.stringify(nativeReport(run)), {mode: 0o600, flag: "wx"});
  printCards(run);
  log(`results: ${file}`);
  log(`report: ${options.report}`);
  if (changes.length) log(`${changes.length} changes since the previous run`);
  return Object.values(run.configs).some((c) => c.error) ? 1 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then((code) => process.exit(code), (error) => { console.error(`lab: ${error.stack || error.message}`); process.exit(1); });
}
