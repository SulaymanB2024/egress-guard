// Service-worker cost in real Chrome: how long a cold start takes until the worker is ready, and how much heap it
// holds once ready. Chrome stops an idle extension worker after 30 seconds and starts it again for the next event,
// so this start is paid many times a day (docs/design/principles.md, "Measure, don't guess").
//   node tests/browser/worker-metrics.mjs [--ext DIR] [--runs N] [--chrome PATH] [--json FILE]
// Without --ext it builds the extension from source with the test fixture lists. Headless, throwaway profile, no
// network (every host resolves to nothing). Each run stops the worker, wakes it by opening the popup, and reads
// performance.now() when __EGBackground.ready settles (milliseconds since that worker started), then the used heap.
import fs from "node:fs";
import path from "node:path";
import {spawn} from "node:child_process";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../scripts/build-browser.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const argv = process.argv.slice(2);
const opt = (name, fallback = null) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : fallback; };
const chromeBin = opt("--chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const runs = Number(opt("--runs", "7"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
fs.mkdirSync(path.join(root, ".cache"), {recursive: true});
const work = fs.mkdtempSync(path.join(root, ".cache", "worker-metrics-"));

let ext = opt("--ext") && path.resolve(opt("--ext"));
if (!ext) {
  build({out: path.join(work, "dist"), lists: loadLists(path.join(here, "fixtures/feeds"), {allowSmall: true, allowMissing: true}), filters: {}, learned: null});
  ext = path.join(work, "dist", "chrome");
}

const profile = path.join(work, "profile");
fs.mkdirSync(profile);
const child = spawn(chromeBin, [
  "--headless", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
  "--disable-sync", "--no-pings", "--disable-breakpad", "--no-proxy-server", "--password-store=basic", "--use-mock-keychain",
  "--host-resolver-rules=MAP * ~NOTFOUND", "about:blank",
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
  const timer = setTimeout(() => { waiting.delete(id); reject(new Error(`${method} timed out`)); }, 60000);
  waiting.set(id, {resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); }});
  toChrome.write(JSON.stringify({id, method, params, ...(sessionId ? {sessionId} : {})}) + "\0");
});
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s.length ? s[Math.floor((s.length - 1) / 2)] : null; };

async function workerTarget(id, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const {targetInfos} = await cdp("Target.getTargets");
    const t = targetInfos.find((x) => x.type === "service_worker" && x.url === `chrome-extension://${id}/background.js`);
    if (t) return t;
    await sleep(50);
  }
  throw new Error("the service worker did not start");
}

let code = 0;
try {
  const {id} = await cdp("Extensions.loadUnpacked", {path: ext});
  const bytes = fs.statSync(path.join(ext, "background.js")).size;
  const startMs = [], heapKB = [];
  // The first start after install also installs rules and state; measure it apart from the steady restarts.
  let first = null;
  for (let run = 0; run <= runs; run++) {
    const target = await workerTarget(id);
    if (run > 0) {
      await cdp("Target.closeTarget", {targetId: target.targetId});   // stops the worker, as Chrome does when idle
      for (let i = 0; i < 100; i++) {
        const {targetInfos} = await cdp("Target.getTargets");
        if (!targetInfos.some((x) => x.targetId === target.targetId)) break;
        await sleep(50);
      }
      const {targetId: pageId} = await cdp("Target.createTarget", {url: `chrome-extension://${id}/popup.html`});
      const woke = await workerTarget(id);
      const sw = (await cdp("Target.attachToTarget", {targetId: woke.targetId, flatten: true})).sessionId;
      const ready = await cdp("Runtime.evaluate", {expression: "__EGBackground.ready.then(() => performance.now())", awaitPromise: true, returnByValue: true}, sw);
      await sleep(1000);
      await cdp("HeapProfiler.collectGarbage", {}, sw).catch(() => {});
      const heap = await cdp("Runtime.getHeapUsage", {}, sw);
      startMs.push(Math.round(ready.result.value));
      heapKB.push(Math.round(heap.usedSize / 1024));
      await cdp("Target.closeTarget", {targetId: pageId});
    } else {
      // The install start: wait until the worker defines its API, then until it is ready.
      const sw = (await cdp("Target.attachToTarget", {targetId: target.targetId, flatten: true})).sessionId;
      for (let i = 0; i < 200 && first === null; i++) {
        const ready = await cdp("Runtime.evaluate", {expression: "typeof __EGBackground === 'object' ? __EGBackground.ready.then(() => performance.now()) : null", awaitPromise: true, returnByValue: true}, sw);
        if (typeof ready.result.value === "number") first = Math.round(ready.result.value); else await sleep(50);
      }
      await sleep(3000);   // let install-time work (rules, state) finish before the timed restarts
    }
  }
  const result = {ext: path.relative(root, ext) || ext, bytes, runs, installStartMs: first, startMs, medianStartMs: median(startMs), heapKB, medianHeapKB: median(heapKB)};
  console.log(JSON.stringify(result));
  if (opt("--json")) fs.writeFileSync(opt("--json"), JSON.stringify(result, null, 2) + "\n");
} catch (error) {
  console.error(error.stack || String(error));
  code = 1;
} finally {
  try { await cdp("Browser.close"); } catch {}
  await sleep(300);
  try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
  fs.rmSync(work, {recursive: true, force: true});
  process.exit(code);
}
