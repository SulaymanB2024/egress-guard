// Interleaved paired loads. Renderer CPU time uses CDP threadTicks; elapsed navigation
// time qualifies only in a quiet window. Both arms must finish the same round.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {medianInterval, pairedHodgesLehmann, median} from "./stats.mjs";

export const DURATION_METRICS = ["ScriptDuration", "TaskDuration", "RecalcStyleDuration", "LayoutDuration"];
export const WORK_METRICS = [...DURATION_METRICS, "JSHeapUsedSize"];
export const TIME_BUDGET = {upper: 3, width: 5}; // milliseconds, for elapsed or thread time
const HEAP_BUDGET = {upper: 512 * 1024, width: 512 * 1024}; // retained bytes after GC
const STRUCTURE_BUDGETS = {packagedRules: 500, activeRules: 500, packagedRegexRules: 10, activeRegexRules: 10, contentScriptBytes: 16 * 1024};

/** Check before launch and throughout any qualifying wall-clock study. */
export function assertQuietWindow(load = os.loadavg()[0], cores = os.cpus().length) {
  const limit = cores / 2;
  if (!Number.isFinite(load) || !Number.isFinite(cores) || cores < 1 || load > limit) {
    throw new Error(`Wall-clock cost study requires 1-minute load ≤ ${limit} (${cores} cores); observed ${load.toFixed(2)}. Use the paired work gate or wait for a quiet slot.`);
  }
  return {load, limit};
}

const zeroInventory = () => ({packagedRules: 0, packagedRegexRules: 0, enabledStaticRules: 0, enabledStaticRegexRules: 0,
  dynamicRules: 0, dynamicRegexRules: 0, sessionRules: 0, sessionRegexRules: 0, activeRules: 0, activeRegexRules: 0,
  manifestContentScriptBytes: 0, registeredContentScriptBytes: 0, contentScriptBytes: 0, declaredContentScriptBytes: 0});

/** Inspect the exact unpacked artifact and the disposable browser's actual rules/registrations. */
export function costInventory(extension, runtime) {
  if (!extension) return zeroInventory();
  const file = (name) => path.join(extension, name);
  const manifest = JSON.parse(fs.readFileSync(file("manifest.json"), "utf8"));
  const counts = zeroInventory();
  const enabled = new Set(runtime.enabledStaticIds);
  for (const resource of manifest.declarative_net_request?.rule_resources || []) {
    const rules = JSON.parse(fs.readFileSync(file(resource.path), "utf8"));
    const regex = rules.filter((r) => r.condition.regexFilter !== undefined).length;
    counts.packagedRules += rules.length;
    counts.packagedRegexRules += regex;
    if (resource.enabled && !enabled.has(resource.id)) throw new Error(`Expected ruleset is inactive: ${resource.id}`);
    if (enabled.delete(resource.id)) {
      counts.enabledStaticRules += rules.length;
      counts.enabledStaticRegexRules += regex;
    }
  }
  if (enabled.size) throw new Error("Chrome reports an unknown enabled static ruleset");
  for (const kind of ["dynamic", "session"]) {
    counts[`${kind}Rules`] = runtime[kind].rules;
    counts[`${kind}RegexRules`] = runtime[kind].regex;
  }
  const scriptFiles = (scripts) => scripts.flatMap((entry) => [...(entry.js || []), ...(entry.css || [])].map((name) => path.normalize(name)));
  const scriptBytes = (files) => files.reduce((sum, name) => sum + fs.statSync(file(name)).size, 0);
  const declared = scriptFiles(manifest.content_scripts || []), registered = scriptFiles(runtime.registeredScripts);
  const all = [...declared, ...registered];
  counts.manifestContentScriptBytes = scriptBytes([...new Set(declared)]);
  counts.registeredContentScriptBytes = scriptBytes([...new Set(registered)]);
  // A shared asset registered on many mutually exclusive sites is one payload.
  // Keep the declaration sum too, to expose repeated injection registrations.
  counts.contentScriptBytes = scriptBytes([...new Set(all)]);
  counts.declaredContentScriptBytes = scriptBytes(all);
  counts.activeRules = counts.enabledStaticRules + counts.dynamicRules + counts.sessionRules;
  counts.activeRegexRules = counts.enabledStaticRegexRules + counts.dynamicRegexRules + counts.sessionRegexRules;
  if (!Object.values(counts).every((n) => Number.isSafeInteger(n) && n >= 0)) throw new Error("Invalid DNR or content-script counts");
  return counts;
}

/** The structural guardrails allow at most 1% growth and the stated absolute cap. */
export function assessInventory(parent, candidate) {
  return Object.fromEntries(Object.entries(STRUCTURE_BUDGETS).map(([metric, cap]) => {
    const limit = Math.min(cap, Math.ceil(parent[metric] * 0.01));
    const difference = candidate[metric] - parent[metric];
    return [metric, {parent: parent[metric], candidate: candidate[metric], difference, limit,
      passed: Number.isFinite(difference) && Number.isFinite(limit) && difference <= limit}];
  }));
}

export function assessInterval(interval, budget) {
  const finite = Number.isFinite(interval.difference) && Number.isFinite(interval.low) && Number.isFinite(interval.high) && interval.high >= interval.low;
  const width = finite ? interval.high - interval.low : null;
  const precise = finite && width <= budget.width;
  return {...interval, width, upperLimit: budget.upper, widthLimit: budget.width,
    precise, passed: precise && interval.high <= budget.upper};
}

// Predetermine all possible stopping points. Splitting alpha across them preserves
// at least 95% coverage for each paired interval even after an early stop for precision.
function checkpoints(min, max) {
  const looks = [];
  for (let n = min; n < max; n *= 2) looks.push(n);
  looks.push(max);
  return looks;
}

/**
 * `arms` supplies costLoad(url) (or load(url) for an elapsed-only study) and costInventory().
 * Duration metrics are milliseconds of main-thread CPU; heap is bytes. Wall-clock
 * observations are retained for comparison in work mode but cannot authorize a release.
 */
export async function costStudy(arms, pages, {mode = "wall-clock", min = 30, max = mode === "work" ? 60 : 300,
  warmup = 3, base = Object.keys(arms)[0], onRound = () => {}, checkQuiet = assertQuietWindow, checkSafety = () => {}} = {}) {
  const names = Object.keys(arms), pageNames = Object.keys(pages), candidates = names.filter((name) => name !== base);
  if (!["work", "wall-clock"].includes(mode) || !arms[base] || !candidates.length || !pageNames.length ||
    !Number.isInteger(min) || min < 6 || !Number.isInteger(max) || max < min) throw new Error("Cost study needs a base, candidate, pages and valid round limits");
  const looks = checkpoints(min, max), alpha = 0.05 / looks.length;
  const cores = os.cpus().length, hostLoad = {cores, limit: cores / 2, min: Infinity, max: -Infinity};
  const guard = () => {
    checkSafety();
    const load = os.loadavg()[0];
    hostLoad.min = Math.min(hostLoad.min, load); hostLoad.max = Math.max(hostLoad.max, load);
    if (mode === "wall-clock") checkQuiet(load, cores);
  };
  const load = async (arm, url) => {
    guard();
    const sample = await (arm.costLoad ? arm.costLoad(url, {work: mode === "work"}) : arm.load(url));
    guard();
    if (!sample || sample.ok === false || !Number.isFinite(sample.ms) || sample.ms <= 0 ||
      (mode === "work" && !WORK_METRICS.every((key) => Number.isFinite(sample.metrics?.[key]) && sample.metrics[key] >= 0))) {
      throw new Error(`Incomplete cost measurement on ${url}`);
    }
    return sample;
  };
  const takeInventory = async () => {
    const snapshots = {};
    for (const name of names) {
      if (!arms[name].costInventory && mode === "work") throw new Error(`Missing cost inventory for ${name}`);
      if (arms[name].costInventory) snapshots[name] = await arms[name].costInventory();
    }
    return snapshots;
  };
  const samples = Object.fromEntries(names.map((name) => [name, Object.fromEntries(pageNames.map((page) => [page, []]))]));
  guard();
  for (let i = 0; i < warmup; i++) {
    for (const url of Object.values(pages)) for (const name of names) await load(arms[name], url);
    guard();
  }
  const initial = await takeInventory();
  let rounds = 0, converged = false, overhead, workOverhead, comparisons, intervals;
  function analyze() {
    overhead = {}; workOverhead = {}; comparisons = {};
    for (const name of candidates) {
      overhead[name] = {}; workOverhead[name] = {}; comparisons[name] = {};
      for (const page of pageNames) {
        const parent = samples[base][page], candidate = samples[name][page];
        const paired = (field) => pairedHodgesLehmann(parent.map(field), candidate.map(field), {alpha});
        overhead[name][page] = paired((s) => s.ms);
        workOverhead[name][page] = Object.fromEntries(WORK_METRICS.map((key) => [key, paired((s) => s.metrics?.[key])]));
        comparisons[name][page] = mode === "wall-clock" ? {wallClock: assessInterval(overhead[name][page], TIME_BUDGET)} :
          Object.fromEntries(WORK_METRICS.map((key) => [key, assessInterval(workOverhead[name][page][key], key === "JSHeapUsedSize" ? HEAP_BUDGET : TIME_BUDGET)]));
      }
    }
    return Object.values(comparisons).flatMap((byPage) => Object.values(byPage).flatMap(Object.values));
  }
  while (rounds < max) {
    guard();
    const order = rounds % 2 ? [...names].reverse() : names;
    for (const [page, url] of Object.entries(pages)) for (const name of order) samples[name][page].push(await load(arms[name], url));
    rounds++;
    guard();
    if (looks.includes(rounds)) {
      intervals = analyze();
      converged = intervals.every((i) => i.precise);
      onRound(rounds, intervals);
      if (converged) break;
    }
  }
  const final = await takeInventory();
  const structure = {};
  if (mode === "work") for (const name of candidates) {
    structure[name] = {initial: assessInventory(initial[base], initial[name]), final: assessInventory(final[base], final[name])};
  }
  const structurePassed = Object.values(structure).every((snapshots) => Object.values(snapshots).every((metrics) => Object.values(metrics).every((m) => m.passed)));
  const passed = converged && intervals.every((i) => i.passed) && structurePassed;
  const result = {};
  for (const arm of names) result[arm] = {};
  for (const arm of names) for (const page of pageNames) {
    const list = samples[arm][page];
    result[arm][page] = {...medianInterval(list.map((s) => s.ms)), sent: median(list.map((s) => s.sent)), blocked: median(list.map((s) => s.blocked)), failed: median(list.map((s) => s.failed)),
      metrics: Object.fromEntries(WORK_METRICS.map((key) => [key, medianInterval(list.map((s) => s.metrics?.[key]))]))};
  }
  const values = (field) => Object.fromEntries(names.map((arm) => [arm, Object.fromEntries(pageNames.map((page) => [page, samples[arm][page].map(field)]))]));
  guard();
  return {mode, rounds, converged, base, hostLoad, confidence: {level: 0.95, method: "paired Hodges–Lehmann / signed-rank", looks, perLookAlpha: alpha},
    arms: result, overhead, workOverhead, inventory: {initial, final}, gate: {passed, comparisons, structure},
    samples: values((s) => s.ms), metricSamples: values((s) => s.metrics ?? null)};
}
