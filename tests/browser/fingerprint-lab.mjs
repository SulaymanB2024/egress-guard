// Native measurement, never the user's profile. All HTTP traffic is restricted
// to two local fixture origins; optional CreepJS runs from a supplied local build.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitFor} from "./cdp.mjs";
import {assess, sanitize, assessCreep, sanitizeCreep, CREEP_COMPONENTS} from "./fingerprint-assessment.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const HOSTS = ["eg-eval-a.test", "eg-eval-b.test"];

export function parseOptions(args) {
  const out = {rounds: 2}, seen = new Set();
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    assert(["--chrome", "--extension", "--out", "--creepjs", "--rounds"].includes(arg) && !seen.has(arg), "Unknown or duplicate option");
    seen.add(arg); const value = args[++index]; assert(value && !value.startsWith("--"), "Missing option value");
    out[arg.slice(2)] = arg === "--rounds" ? Number(value) : path.resolve(value);
  }
  for (const key of ["chrome", "extension", "out"]) assert(out[key], `Missing --${key}`);
  assert(Number.isInteger(out.rounds) && out.rounds >= 2 && out.rounds <= 5, "Use 2–5 rounds");
  assert(fs.existsSync(out.chrome) && fs.existsSync(path.join(out.extension, "manifest.json")), "Existing Chrome and built extension required");
  if (out.creepjs) assert(fs.statSync(out.creepjs).isDirectory() && fs.existsSync(path.join(out.creepjs, "index.html")), "Use a local built CreepJS directory with index.html");
  return out;
}

// This function runs unmodified in Window, iframe and dedicated Worker realms.
export async function probe() {
  const out = {gpc: typeof navigator.globalPrivacyControl === "boolean" ? navigator.globalPrivacyControl : null};
  try {
    const proto = Object.getPrototypeOf(navigator), descriptor = Object.getOwnPropertyDescriptor(proto, "globalPrivacyControl");
    let foreignReceiverThrows = false;
    try { if (descriptor?.get) Reflect.apply(descriptor.get, {}, []); } catch { foreignReceiverThrows = true; }
    out.descriptor = {present: Boolean(descriptor), own: Object.hasOwn(navigator, "globalPrivacyControl"),
      nativeLike: descriptor?.get ? Function.prototype.toString.call(descriptor.get).includes("[native code]") : false, foreignReceiverThrows};
  } catch { out.descriptor = null; }
  try {
    const canvas = typeof document === "object" ? document.createElement("canvas") : new OffscreenCanvas(220, 70);
    canvas.width = 220; canvas.height = 70;
    const context = canvas.getContext("2d");
    context.fillStyle = "#fa7"; context.fillRect(0, 0, 220, 70);
    context.fillStyle = "#246"; context.font = "16px Arial"; context.fillText("Egress privacy probe Ω 😀", 7, 35);
    out.canvas = Array.from(context.getImageData(0, 0, 220, 70).data);
  } catch { out.canvas = null; }
  try {
    const canvas = typeof document === "object" ? document.createElement("canvas") : new OffscreenCanvas(16, 16);
    const gl = canvas.getContext("webgl"), debug = gl.getExtension("WEBGL_debug_renderer_info");
    out.webgl = [gl.getParameter(gl.VENDOR), gl.getParameter(gl.RENDERER), gl.getParameter(gl.MAX_TEXTURE_SIZE),
      debug ? gl.getParameter(debug.UNMASKED_VENDOR_WEBGL) : null, debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : null];
    gl.getExtension("WEBGL_lose_context")?.loseContext();
  } catch { out.webgl = null; }
  try {
    const Audio = globalThis.OfflineAudioContext || globalThis.webkitOfflineAudioContext;
    if (!Audio) throw new Error("unavailable");
    const audio = new Audio(1, 4096, 44100), oscillator = audio.createOscillator(), compressor = audio.createDynamicsCompressor();
    oscillator.type = "triangle"; oscillator.frequency.value = 10000; oscillator.connect(compressor); compressor.connect(audio.destination); oscillator.start();
    const buffer = await Promise.race([audio.startRendering(), new Promise((_, reject) => setTimeout(() => reject(new Error("audio timeout")), 3000))]);
    out.audio = Array.from(buffer.getChannelData(0).slice(1000, 2000));
  } catch { out.audio = null; }
  try { out.screen = [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth, devicePixelRatio]; } catch { out.screen = null; }
  try { out.timezone = [Intl.DateTimeFormat().resolvedOptions().timeZone, new Date(2026, 0, 1).getTimezoneOffset(), new Date(2026, 6, 1).getTimezoneOffset()]; } catch { out.timezone = null; }
  out.hardware = [navigator.hardwareConcurrency ?? null, navigator.deviceMemory ?? null, navigator.platform ?? null, navigator.language ?? null];
  return out;
}

export async function run(options) {
  const report = {schema: 1, nativeExecuted: false, qualification: "FAIL", checks: [], exposures: [],
    scope: "One-machine baseline/protected headless Chrome persistence and realm consistency; no IP routing, uniqueness, population anonymity or entropy estimate.", arms: {}};
  const fd = fs.openSync(options.out, "wx", 0o600), key = crypto.randomBytes(32);
  const cache = path.join(ROOT, ".cache"); fs.mkdirSync(cache, {recursive: true});
  const work = fs.mkdtempSync(path.join(cache, "fingerprint-eval-"));
  let browser, server;
  try {
    const probeSource = `(${probe.toString()})`, hits = [];
    server = http.createServer((req, res) => {
      const url = new URL(req.url, "http://fixture"), host = String(req.headers.host || "").split(":")[0];
      if (!HOSTS.includes(host)) { res.writeHead(403); res.end(); return; }
      hits.push({host, route: url.pathname, gpc: req.headers["sec-gpc"] ?? null});
      res.setHeader("Cache-Control", "no-store");
      if (url.pathname === "/worker.js") {
        res.setHeader("Content-Type", "text/javascript"); res.end(`onmessage=async()=>postMessage(await ${probeSource}());`); return;
      }
      if (options.creepjs && url.pathname.startsWith("/creepjs/")) {
        let decoded;
        try { decoded = decodeURIComponent(url.pathname.slice(9)) || "index.html"; } catch { res.writeHead(400); res.end(); return; }
        const root = fs.realpathSync(options.creepjs), file = path.resolve(root, decoded);
        try {
          if (!file.startsWith(root + path.sep) || !fs.realpathSync(file).startsWith(root + path.sep) || !fs.statSync(file).isFile() || fs.statSync(file).size > 10 * 1024 * 1024) throw new Error("invalid file");
          const type = {".js": "text/javascript", ".html": "text/html", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png"}[path.extname(file)] || "application/octet-stream";
          res.setHeader("Content-Type", type); res.end(fs.readFileSync(file));
        } catch { res.writeHead(404); res.end(); }
        return;
      }
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.end(`<!doctype html><title>Egress controlled fingerprint evaluation</title><p id="control">Fixture ready</p><script>window.probe=${probeSource};addEventListener('message',async event=>{if(event.data?.nonce==='eg-eval'&&event.source===parent&&['http://${HOSTS[0]}:${server.address().port}','http://${HOSTS[1]}:${server.address().port}'].includes(event.origin)){event.source.postMessage({nonce:event.data.nonce,value:await probe()},event.origin)}});</script>`);
    });
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    if (options.creepjs) {
      const manifest = path.join(options.creepjs, "SOURCE.json");
      let source = {};
      if (fs.existsSync(manifest)) { try { source = JSON.parse(fs.readFileSync(manifest, "utf8")); } catch {} }
      report.creepjsSource = {repository: source.repository === "https://github.com/abrahamjuliot/creepjs" ? source.repository : null,
        revision: /^[a-f0-9]{40}$/.test(source.revision || "") ? source.revision : null,
        scriptSha256: crypto.createHash("sha256").update(fs.readFileSync(path.join(options.creepjs, "creep.js"))).digest("hex")};
    }
    for (const arm of ["baseline", "protected"]) {
      const profile = path.join(work, arm); fs.mkdirSync(profile);
      browser = launch({bin: options.chrome, profile, timeout: 15000,
        args: ["--no-proxy-server", "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
          `--unsafely-treat-insecure-origin-as-secure=${HOSTS.map(host => `http://${host}:${port}`).join(",")}`,
          `--host-resolver-rules=${HOSTS.map(host => `MAP ${host} 127.0.0.1`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`]});
      const {cdp, evaluate} = browser;
      const version = await cdp("Browser.getVersion"); report.nativeExecuted = true;
      if (arm === "protected") {
        const loaded = await cdp("Extensions.loadUnpacked", {path: options.extension});
        const worker = await attachWorker(cdp, loaded.id, {tries: 50}); assert(worker, "Companion service worker did not start");
        await evaluate(worker.sessionId, "__EGBackground.ready.then(()=>true)");
      }
      const {targetId} = await cdp("Target.createTarget", {url: "about:blank", background: true});
      const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
      // Request interception also prevents local copies of third-party test
      // tools from sending fingerprints to public endpoints or literal IPs.
      await cdp("Fetch.enable", {patterns: [{urlPattern: "http*"}]}, sessionId);
      browser.on("Fetch.requestPaused", (params, sourceSession) => {
        if (sourceSession !== sessionId) return;
        let allowed = false;
        try { const u = new URL(params.request.url); allowed = u.protocol === "http:" && HOSTS.includes(u.hostname) && u.port === String(port); } catch {}
        cdp(allowed ? "Fetch.continueRequest" : "Fetch.failRequest", {requestId: params.requestId, ...(allowed ? {} : {errorReason: "BlockedByClient"})}, sessionId).catch(() => {});
      });
      const samples = [];
      for (let round = 0; round < options.rounds; round++) for (let index = 0; index < HOSTS.length; index++) {
        const host = HOSTS[index], other = HOSTS[1 - index];
        await cdp("Page.navigate", {url: `http://${host}:${port}/page?round=${round}`}, sessionId);
        assert(await waitFor(() => evaluate(sessionId, "typeof window.probe==='function' && document.getElementById('control')?.textContent==='Fixture ready'"), 10000), "Document control missing");
        const raw = await evaluate(sessionId, `(async()=>{
          const windowProbe=await probe();
          const same=document.createElement('iframe');same.src='/frame';document.body.append(same);
          await new Promise((resolve,reject)=>{same.onload=resolve;setTimeout(()=>reject(Error('same frame timeout')),7000)});
          const sameFrame=await same.contentWindow.probe();
          const cross=document.createElement('iframe');cross.src='http://${other}:${port}/frame';document.body.append(cross);
          await new Promise((resolve,reject)=>{cross.onload=resolve;setTimeout(()=>reject(Error('cross frame timeout')),7000)});
          const crossFrame=await new Promise((resolve,reject)=>{const nonce='eg-eval';
            const listener=e=>{if(e.source===cross.contentWindow&&e.origin==='http://${other}:${port}'&&e.data?.nonce===nonce){removeEventListener('message',listener);resolve(e.data.value)}};
            addEventListener('message',listener);cross.contentWindow.postMessage({nonce},'http://${other}:${port}');setTimeout(()=>reject(Error('cross probe timeout')),7000)});
          const worker=await new Promise((resolve,reject)=>{const w=new Worker('/worker.js');w.onmessage=e=>{w.terminate();resolve(e.data)};w.onerror=()=>{w.terminate();reject(Error('worker failed'))};w.postMessage('go');setTimeout(()=>{w.terminate();reject(Error('worker timeout'))},7000)});
          same.remove();cross.remove();return {window:windowProbe,sameFrame,crossFrame,worker};
        })()`);
        const control = hits.findLast(hit => hit.host === host && hit.route === "/page");
        samples.push({site: index === 0 ? "a" : "b", round, control: Boolean(control), headerGpc: control?.gpc ?? null,
          contexts: Object.fromEntries(Object.entries(raw).map(([context, value]) => [context, sanitize(value, key)]))});
      }
      report.arms[arm] = {browser: version.product, samples};
      if (options.creepjs) {
        await cdp("Page.navigate", {url: `http://${HOSTS[0]}:${port}/creepjs/index.html`}, sessionId);
        const ready = await waitFor(() => evaluate(sessionId, "Boolean(window.Fingerprint && window.Creep)"), 25000);
        const raw = ready ? await evaluate(sessionId, `({components:Object.fromEntries(${JSON.stringify(CREEP_COMPONENTS)}.map(key=>[key,window.Fingerprint[key]?.$hash??null])),lieCount:window.Fingerprint.lies?.totalLies??window.Fingerprint.lies?.lieCount??null,lieProperties:Object.keys(window.Fingerprint.lies?.data??{})})`) : null;
        report.arms[arm].creepjs = raw ? sanitizeCreep(raw, key) : {completed: false};
      }
      await browser.close(); browser = null;
    }
    Object.assign(report, assess(report.arms));
    report.checks.push(...(options.creepjs ? assessCreep(report.arms.baseline.creepjs, report.arms.protected.creepjs) :
      [{name: "External CreepJS source coverage", status: "NOT_TESTED", detail: "Supply --creepjs /path/to/local-built-tool to add the upstream suite. Built-in probes are inspired by its methods and are not CreepJS execution."}]));
    report.qualification = report.checks.some(row => ["ERROR", "FAIL"].includes(row.status)) ? "FAIL" : "PASS";
  } catch (error) {
    report.checks.push({name: "Native fingerprint evaluation completion", status: "ERROR", detail: String(error.message).slice(0,350)});
  } finally {
    if (browser) await browser.close().catch(() => {});
    if (server) await new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });
    fs.rmSync(work, {recursive: true, force: true});
    fs.writeFileSync(fd, JSON.stringify(report, null, 2) + "\n"); fs.closeSync(fd);
  }
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  run(parseOptions(process.argv.slice(2))).then(report => {
    console.log(JSON.stringify({qualification: report.qualification, checks: report.checks}));
    process.exitCode = report.qualification === "FAIL" ? 1 : 0;
  }).catch(error => { console.error(error.message); process.exitCode = 1; });
}
