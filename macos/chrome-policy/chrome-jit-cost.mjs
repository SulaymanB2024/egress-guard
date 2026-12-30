// A generation-only policy decision needs a measured JIT tradeoff. This uses
// the existing lab's exact clean/tracker page set, not live sites or profiles.
// It measures the V8 --jitless flag, NOT the installed enterprise policy or
// per-site exception behavior. All navigations are mapped to an owned server.
// node macos/chrome-policy/chrome-jit-cost.mjs --rounds 60 --out /new/private/result.json
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, stockProfile, waitFor, removeProfile, DEFAULT_CHROME} from "../../tests/browser/support/cdp.mjs";
import {RENDER_FLAGS} from "../../tests/browser/fingerprint/render-policy.mjs";
import {startServer} from "../../lab/lib/server.mjs";
import {handleSite, handleFallback, PUBLISHERS} from "../../lab/lib/site.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const PAGES = {trackers: `https://${PUBLISHERS[0]}/lab/load`, clean: `https://${PUBLISHERS[0]}/lab/load-clean`};
const ARM_NAMES = ["normal", "jitless"];
const round = value => Math.round(value * 100) / 100;

function median(list) {
  const values = [...list].sort((a, b) => a - b), middle = values.length >> 1;
  return values.length % 2 ? values[middle] : (values[middle - 1] + values[middle]) / 2;
}

/** Resample round pairs together; never independently sort/resample the arms. */
export function pairedSummary(pairs, {resamples = 4000, seed = 20261205} = {}) {
  assert(Array.isArray(pairs) && pairs.length >= 6, "Need at least six complete navigation pairs");
  assert(pairs.every(p => Array.isArray(p) && p.length === 2 && p.every(v => Number.isFinite(v) && v > 0)), "Invalid or missing navigation timing");
  const a = pairs.map(p => p[0]), b = pairs.map(p => p[1]);
  const normal = median(a), jitless = median(b), bootstrap = [];
  let state = seed % 2147483647 || 1;
  for (let i = 0; i < resamples; i++) {
    const x = [], y = [];
    for (let k = 0; k < pairs.length; k++) {
      state = state * 16807 % 2147483647;
      const p = pairs[state % pairs.length]; x.push(p[0]); y.push(p[1]);
    }
    bootstrap.push(median(y) - median(x));
  }
  bootstrap.sort((x, y) => x - y);
  return {pairs: pairs.length, normalMs: round(normal), jitlessMs: round(jitless), differenceMs: round(jitless - normal),
    medianPairDeltaMs: round(median(pairs.map(([x, y]) => y - x))),
    ci95Ms: [round(bootstrap[Math.floor(0.025 * resamples)]), round(bootstrap[Math.ceil(0.975 * resamples) - 1])]};
}

function options(args) {
  const out = {chrome: DEFAULT_CHROME, rounds: 60};
  const seen = new Set();
  for (let i = 0; i < args.length; i++) {
    const key = args[i];
    assert(["--chrome", "--rounds", "--out"].includes(key) && !seen.has(key) && args[i + 1], "Unknown or incomplete cost option");
    seen.add(key); out[key.slice(2)] = args[++i];
  }
  out.rounds = Number(out.rounds);
  assert(Number.isInteger(out.rounds) && out.rounds >= 20 && out.rounds <= 300, "Use 20–300 paired rounds");
  assert(out.out && !fs.existsSync(out.out), "Supply a new output file via --out");
  return out;
}

function enoughDisk(dir) {
  const stat = fs.statfsSync(dir);
  return stat.bavail * stat.bsize >= 5 * 1024 ** 3;
}

async function openArm({chrome, profile, server, jitless}) {
  fs.mkdirSync(profile); stockProfile(profile);
  const browser = launch({bin: chrome, profile, detached: false, timeout: 60000, args: [
    ...RENDER_FLAGS, "--enable-automation", "--no-proxy-server", "--disable-quic", "--window-size=1440,900",
    `--ignore-certificate-errors-spki-list=${server.spki}`, `--host-resolver-rules=MAP * 127.0.0.1:${server.port}`,
    ...(jitless ? ["--js-flags=--jitless"] : []),
  ]});
  try {
    const {cdp, evaluate} = browser;
    const version = (await cdp("Browser.getVersion")).product;
    const command = await cdp("Browser.getBrowserCommandLine");
    const hasFlag = command.arguments.includes("--js-flags=--jitless");
    assert.equal(hasFlag, jitless, "JIT arm command-line control failed");
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank", background: true});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    await cdp("Page.enable", {}, sessionId); await cdp("Network.enable", {}, sessionId);
    await cdp("Network.setCacheDisabled", {cacheDisabled: true}, sessionId);
    await cdp("Page.bringToFront", {}, sessionId);
    let capabilities = null, loadEvents = 0;
    browser.on("Page.loadEventFired", (_event, source) => { if (source === sessionId) loadEvents++; });
    async function load(url) {
      // Like the measured lab cost path, use a fresh performance agent per
      // navigation: Chrome can recreate its cumulative counters on documents.
      const {sessionId: measurement} = await cdp("Target.attachToTarget", {targetId, flatten: true});
      try {
        await cdp("Performance.enable", {timeDomain: "threadTicks"}, measurement);
        const before = loadEvents, nav = await cdp("Page.navigate", {url}, sessionId);
        assert(!nav.errorText, "Owned lab navigation failed");
        assert(await waitFor(() => loadEvents > before, 20000, 10), "Owned lab load event failed; do not drop the pair");
        let observed;
        assert(await waitFor(async () => {
          observed = await evaluate(sessionId, `({href:location.href, ready:document.readyState, app:document.documentElement.dataset.app,
            ms:performance.getEntriesByType('navigation')[0]?.loadEventEnd, wasm:typeof WebAssembly==='object'})`);
          return observed.href === url && observed.ready === "complete" && observed.app === "ready" && Number.isFinite(observed.ms) && observed.ms > 0;
        }, 20000, 50), "Owned lab load or app control failed; do not drop the pair");
        capabilities ||= {wasmExposed: observed.wasm};
        const metrics = Object.fromEntries((await cdp("Performance.getMetrics", {}, measurement)).metrics.map(m => [m.name, m.value]));
        const task = metrics.TaskDuration * 1000, script = metrics.ScriptDuration * 1000;
        assert(Number.isFinite(metrics.ThreadTime) && metrics.ThreadTime > 0 && Number.isFinite(task) && task > 0 && Number.isFinite(script) && script > 0, "Missing renderer CPU counters");
        return {ms: observed.ms, task, script};
      } finally { await cdp("Target.detachFromTarget", {sessionId: measurement}).catch(() => {}); }
    }
    return {load, version, hasFlag, get capabilities() { return capabilities; }, close: browser.close};
  } catch (error) {
    await browser.close(); throw error;
  }
}

async function run(opt) {
  const cache = path.join(ROOT, ".cache"); fs.mkdirSync(cache, {recursive: true});
  assert(enoughDisk(cache), "Less than 5 GB free; do not start Chrome");
  const work = fs.mkdtempSync(path.join(cache, "chrome-jit-cost-"));
  const arms = {}, profiles = {}, samples = {clean: {ms: [], task: [], script: []}, trackers: {ms: [], task: [], script: []}};
  let server;
  const loadStart = os.loadavg()[0], started = Date.now();
  let maxLoad = loadStart;
  try {
    server = await startServer({certDir: path.join(work, "cert"), handle(req, res, url) { return handleSite(req, res, url) || handleFallback(req, res, url); }});
    for (const name of ARM_NAMES) {
      profiles[name] = path.join(work, name);
      arms[name] = await openArm({chrome: opt.chrome, profile: profiles[name], server, jitless: name === "jitless"});
    }
    assert.equal(arms.normal.version, arms.jitless.version, "Browser version changed between arms");
    // Identical uncached URLs, alternating order each round; warm-ups excluded.
    for (let r = -3; r < opt.rounds; r++) {
      const order = r % 2 ? [...ARM_NAMES].reverse() : ARM_NAMES;
      for (const [page, base] of Object.entries(PAGES)) {
        const values = {}, url = `${base}?jit_round=${r}`;
        for (const name of order) values[name] = await arms[name].load(url);
        if (r >= 0) for (const metric of ["ms", "task", "script"]) samples[page][metric].push([values.normal[metric], values.jitless[metric]]);
      }
      if (r >= 0) maxLoad = Math.max(maxLoad, os.loadavg()[0]);
      if (r >= 0 && (r + 1) % 10 === 0) {
        assert(enoughDisk(cache), "Less than 5 GB free; stop Chrome");
        console.log(`JIT cost ${r + 1}/${opt.rounds} complete paired rounds`);
      }
    }
    const summary = Object.fromEntries(Object.entries(samples).map(([page, byMetric]) => [page,
      {navigation: pairedSummary(byMetric.ms), rendererTask: pairedSummary(byMetric.task), rendererScript: pairedSummary(byMetric.script)}]));
    const endLoad = os.loadavg()[0]; maxLoad = Math.max(maxLoad, endLoad);
    const report = {browser: arms.normal.version, flag: "--js-flags=--jitless", rounds: opt.rounds, warmupRounds: 3,
      comparison: "bare disposable Chrome against otherwise identical --jitless Chrome, same local lab load pages",
      flagReadback: {normal: arms.normal.hasFlag, jitless: arms.jitless.hasFlag}, capabilities: {normal: arms.normal.capabilities, jitless: arms.jitless.capabilities},
      machineLoad: {start1m: round(loadStart), max1m: round(maxLoad), end1m: round(endLoad), quietAtSampledChecks: maxLoad <= 4},
      elapsedSeconds: round((Date.now() - started) / 1000), pages: summary,
      samples: Object.fromEntries(Object.entries(samples).map(([page, metrics]) => [page,
        Object.fromEntries(Object.entries(metrics).map(([metric, pairs]) => [metric, pairs.map(p => p.map(round))]))]))};
    fs.writeFileSync(opt.out, JSON.stringify(report, null, 2) + "\n", {flag: "wx", mode: 0o600});
    console.log(JSON.stringify({browser: report.browser, rounds: report.rounds, machineLoad: report.machineLoad, capabilities: report.capabilities, pages: summary}));
  } finally {
    for (const arm of Object.values(arms)) await arm.close().catch(() => {});
    if (server) await server.close();
    for (const profile of Object.values(profiles)) await removeProfile(profile);
    fs.rmSync(work, {recursive: true, force: true});
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { await run(options(process.argv.slice(2))); }
  catch (error) { console.error(String(error.message || error)); process.exitCode = 1; }
}
