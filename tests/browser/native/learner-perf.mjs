// Page-load and CPU cost of the Chrome companion's request observers. Not part of `node --test`; run it explicitly:
//   node tests/browser/native/learner-perf.mjs [--ext DIR | --none] [--loads N] [--subresources N] [--chrome PATH] [--json FILE]
// Without --ext it builds the current tree with the fixture lists; --ext measures an already built unpacked extension
// (for example one built from main, to compare before and after); --none measures Chrome without any extension.
// Each measured load opens /bench on one of ten fixture sites. The page pulls --subresources third-party images,
// scripts and beacons from eight unlisted hosts, all carrying identifier-like query values, so every request passes the
// learner's listeners and none is blocked by a list. Reported: median and p90 load time (navigation start to load event),
// the service worker's sampled JavaScript CPU over the measured loads, and the CPU time of all Chrome processes.
// Same isolation as chrome-headless.mjs: throwaway profile, fixture names mapped to loopback, everything else NOTFOUND.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {execFileSync, spawn} from "node:child_process";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../../scripts/build-browser.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const argv = process.argv.slice(2);
const opt = (name, fallback = null) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : fallback; };
const chromeBin = opt("--chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const LOADS = Number(opt("--loads", "40")), SUBS = Number(opt("--subresources", "120")), WARMUP = 4;
const none = argv.includes("--none");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
fs.mkdirSync(path.join(root, ".cache"), {recursive: true});
const work = fs.mkdtempSync(path.join(root, ".cache", "chrome-perf-"));

let ext = opt("--ext");
if (!none && !ext) {
  build({out: path.join(work, "dist"), lists: loadLists(path.join(here, "../fixtures/feeds"), {allowSmall: true, allowMissing: true})});
  ext = path.join(work, "dist", "chrome");
}

const SITES = Array.from({length: 10}, (_, i) => `bench-${i}.test`);
const PARTIES = Array.from({length: 8}, (_, i) => `tp-${i}.test`);
const GIF = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");
let port = 0;
const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://fixture");
  const host = (req.headers.host || "").replace(/:\d+$/, "");
  const send = (type, body, extra = {}) => { res.writeHead(200, {"content-type": type, "cache-control": "no-store", ...extra}); res.end(body); };
  if (url.pathname === "/bench") {
    const parts = [];
    for (let i = 0; i < SUBS; i++) {
      const party = PARTIES[i % PARTIES.length], id = `u${(i * 7919).toString(36)}Xq${host.length}Z${i % 5}`;
      const src = `http://${party}:${port}/r/${i}?uid=${id}&v=1`;
      if (i % 4 === 0) parts.push(`<script src="${src}&k=s"></script>`);
      else if (i % 4 === 1) parts.push(`<script>navigator.sendBeacon(${JSON.stringify(src + "&k=b")})</script>`);
      else parts.push(`<img src="${src}&k=i">`);
    }
    return send("text/html; charset=utf-8", `<!doctype html><title>Bench</title><p>${host}</p>${parts.join("")}`);
  }
  if (url.searchParams.get("k") === "s") return send("text/javascript", "void 0;");
  if (url.searchParams.get("k") === "b") return send("text/plain", "");
  // Third parties set a cookie, as trackers do; the learner's cookie evidence has something to look at.
  return send("image/gif", GIF, {"set-cookie": `tid=Zk3${host.length}aQ9xP2mL7rT4vB8n; Path=/; Max-Age=3600`});
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
port = server.address().port;

const profile = path.join(work, "profile");
fs.mkdirSync(profile);
const child = spawn(chromeBin, [
  "--headless", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
  "--disable-sync", "--disable-domain-reliability", "--disable-client-side-phishing-detection", "--no-pings",
  "--metrics-recording-only", "--disable-breakpad", "--no-proxy-server", "--password-store=basic", "--use-mock-keychain",
  "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,OptimizationHints,MediaRouter,Translate",
  `--host-resolver-rules=${[...SITES, ...PARTIES].map((h) => `MAP ${h} 127.0.0.1`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`,
  "--window-size=1280,900", "about:blank",
], {stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], detached: true});
const toChrome = child.stdio[3], fromChrome = child.stdio[4];
let inbox = Buffer.alloc(0), nextId = 0;
const waiting = new Map();
fromChrome.on("data", (chunk) => {
  inbox = Buffer.concat([inbox, chunk]);
  let end;
  while ((end = inbox.indexOf(0)) >= 0) {
    const msg = JSON.parse(inbox.subarray(0, end).toString("utf8"));
    inbox = inbox.subarray(end + 1);
    if (msg.id && waiting.has(msg.id)) { const w = waiting.get(msg.id); waiting.delete(msg.id); msg.error ? w.reject(new Error(msg.error.message)) : w.resolve(msg.result); }
  }
});
const cdp = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++nextId;
  waiting.set(id, {resolve, reject});
  toChrome.write(JSON.stringify({id, method, params, ...(sessionId ? {sessionId} : {})}) + "\0");
});
const evaluate = async (sessionId, expression) => (await cdp("Runtime.evaluate", {expression, awaitPromise: true, returnByValue: true}, sessionId)).result.value;
/** CPU seconds used so far by every process in Chrome's process group (browser, network, renderers, extension). */
function chromeCpu() {
  const out = execFileSync("ps", ["-A", "-o", "pgid=,time="], {encoding: "utf8"});
  let total = 0;
  for (const line of out.split("\n")) {
    const [pgid, time] = line.trim().split(/\s+/);
    if (Number(pgid) !== child.pid || !time) continue;
    const parts = time.split(":").map(Number);   // [[hh:]mm:]ss.cc
    total += parts.reduce((acc, v) => acc * 60 + v, 0);
  }
  return total;
}
const pct = (values, p) => { const s = [...values].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };

let summary = null;
try {
  await cdp("Browser.getVersion");
  let sw = null;
  if (!none) {
    const loaded = await cdp("Extensions.loadUnpacked", {path: path.resolve(ext)});
    for (let i = 0; i < 50 && !sw; i++) {
      const {targetInfos} = await cdp("Target.getTargets");
      const t = targetInfos.find((x) => x.type === "service_worker" && x.url === `chrome-extension://${loaded.id}/background.js`);
      if (t) sw = (await cdp("Target.attachToTarget", {targetId: t.targetId, flatten: true})).sessionId;
      else await sleep(200);
    }
    await evaluate(sw, "__EGBackground.ready.then(() => true)");
  }
  const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
  const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
  await cdp("Page.enable", {}, page);
  const load = async (url) => {
    await cdp("Page.navigate", {url}, page);
    for (let i = 0; i < 400; i++) {
      await sleep(25);
      const ms = await evaluate(page, "(() => { const n = performance.getEntriesByType('navigation')[0]; return n && n.loadEventEnd > 0 ? n.loadEventEnd - n.startTime : 0; })()").catch(() => 0);
      if (ms > 0) return ms;
    }
    throw new Error(`timed out loading ${url}`);
  };
  for (let i = 0; i < WARMUP; i++) await load(`http://${SITES[i % SITES.length]}:${port}/bench?w=${i}`);
  if (sw) { await cdp("Profiler.enable", {}, sw); await cdp("Profiler.setSamplingInterval", {interval: 200}, sw); await cdp("Profiler.start", {}, sw); }
  const cpu0 = chromeCpu(), t0 = Date.now();
  const times = [];
  for (let i = 0; i < LOADS; i++) times.push(await load(`http://${SITES[i % SITES.length]}:${port}/bench?i=${i}`));
  const wall = Date.now() - t0, cpu = chromeCpu() - cpu0;
  let workerMs = null, observerMs = null;
  if (sw) {
    const {profile} = await cdp("Profiler.stop", {}, sw);
    const idle = new Set(profile.nodes.filter((n) => n.callFrame.functionName === "(idle)").map((n) => n.id));
    let busy = 0;
    for (let i = 0; i < profile.samples.length; i++) if (!idle.has(profile.samples[i])) busy += profile.timeDeltas[i] || 0;
    workerMs = Math.round(busy / 1000);
    // CPU spent inside the webRequest observers alone (Chrome's event dispatch plus the learner), apart from policy work.
    const parent = new Map(), byNode = new Map(profile.nodes.map((n) => [n.id, n]));
    for (const n of profile.nodes) for (const c of n.children || []) parent.set(c, n.id);
    const under = new Map();
    const observer = (id) => {
      if (under.has(id)) return under.get(id);
      const f = byNode.get(id).callFrame;
      const hit = /webRequestEvent/.test(f.url) || ["learnFrom", "learnRecord", "observeRequest", "observeBlocked"].includes(f.functionName) ||
        (parent.has(id) ? observer(parent.get(id)) : false);
      under.set(id, hit);
      return hit;
    };
    let obs = 0;
    for (let i = 0; i < profile.samples.length; i++) if (observer(profile.samples[i])) obs += profile.timeDeltas[i] || 0;
    observerMs = Math.round(obs / 1000);
    if (argv.includes("--top")) {
      const self = new Map(), byId = new Map(profile.nodes.map((n) => [n.id, n]));
      for (let i = 0; i < profile.samples.length; i++) {
        const n = byId.get(profile.samples[i]), f = n.callFrame;
        const key = `${f.functionName || "(anonymous)"} ${f.url.split("/").pop()}:${f.lineNumber + 1}`;
        self.set(key, (self.get(key) || 0) + (profile.timeDeltas[i] || 0));
      }
      for (const [k, v] of [...self].sort((a, b) => b[1] - a[1]).slice(0, 25)) console.log(`${Math.round(v / 1000)} ms  ${k}`);
    }
  }
  // Detection must not change with the observer: every bench party shares one identifier across sites.
  const learned = sw ? await evaluate(sw, `__EGBackground.handle({type: "popup-state", tabUrl: "about:blank"}, {id: chrome.runtime.id, url: "chrome-extension://" + chrome.runtime.id + "/popup.html"}).then((s) => s.learning && s.learning.learned.map((x) => x.party + ":" + x.action).sort())`) : null;
  summary = {learned, extension: none ? "none" : path.relative(root, path.resolve(ext)), loads: LOADS, subresources: SUBS,
    loadMs: {median: Math.round(pct(times, 0.5)), p90: Math.round(pct(times, 0.9)), mean: Math.round(times.reduce((a, b) => a + b, 0) / times.length)},
    workerCpuMs: workerMs, observerCpuMs: observerMs, chromeCpuS: Math.round(cpu * 100) / 100, wallS: Math.round(wall / 100) / 10};
  console.log(JSON.stringify(summary));
  if (opt("--json")) fs.writeFileSync(opt("--json"), JSON.stringify(summary, null, 2));
} finally {
  try { await cdp("Browser.close"); } catch {}
  await sleep(400);
  try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
  server.close();
  fs.rmSync(work, {recursive: true, force: true});
  process.exit(summary ? 0 : 1);
}
