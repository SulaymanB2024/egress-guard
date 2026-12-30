// Optional real-Chrome check. Not part of `node --test`; run it explicitly:
//   node tests/browser/native/chrome-headless.mjs [--chrome PATH] [--feeds DIR] [--shots DIR] [--learn-dump FILE.jsonl]
// Builds the Chrome extension into a throwaway folder under .cache/ with the fixture lists in
// tests/browser/fixtures/feeds (plus, with --feeds, the full lists from a proxy feed cache, to prove
// Chrome indexes the real rulesets). Launches headless Chrome with a throwaway --user-data-dir (never
// the user's profile), loads the extension over the DevTools pipe (Extensions.loadUnpacked, because
// branded Chrome ignores --load-extension), and serves the publisher fixture from 127.0.0.1. Host
// resolution maps only the fixture names to loopback and everything else to NOTFOUND, with no proxy,
// so nothing external is contacted. --shots writes popup and warning-page PNGs.
import fs from "node:fs";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import {spawn} from "node:child_process";
import {fileURLToPath} from "node:url";
import {build, loadLists, loadLearnedFeeds, FILTER_LISTS} from "../../../scripts/build-browser.mjs";
import {stockProfile} from "../support/cdp.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const argv = process.argv.slice(2);
const opt = (name, fallback = null) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : fallback; };
const chromeBin = opt("--chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const realFeeds = opt("--feeds");
const shots = opt("--shots");
const protectionShots = opt("--protection-shots") || shots;
const protectionOnly = argv.includes("--protection-only");
const fixtureDir = path.join(here, "../fixtures/publisher");
fs.mkdirSync(path.join(root, ".cache"), {recursive: true});
const work = fs.mkdtempSync(path.join(root, ".cache", "chrome-check-"));
const results = [];
const check = (name, ok, detail = "") => { results.push({name, ok, detail}); console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- extension build ---------------------------------------------------------------
const fixtureLists = loadLists(path.join(here, "../fixtures/feeds"), {allowSmall: true, allowMissing: true});
let lists = fixtureLists;
if (realFeeds) {
  const real = loadLists(path.resolve(realFeeds), {log: (m) => console.log(`note: ${m}`)});
  lists = {};
  for (const kind of Object.keys(real)) {
    lists[kind] = {names: [...real[kind].names, ...fixtureLists[kind].names],
      sources: [...real[kind].sources, ...fixtureLists[kind].sources.map(source => ({...source, id: "fixture-" + source.id}))]};
  }
}
const t0 = Date.now();
// Learned addresses: a fixture feed standing in for learn/browser_classifier.py's output.
const bounceFixtureSource = {...FILTER_LISTS.find(spec => spec.id === "adguard-clickthroughs"),
  name: "Synthetic bounce cookie control", url: "fixture://email-cookie-control", stale: false, version: "synthetic-cookie-control",
  fetched_at: Date.now() / 1000, sha256: crypto.createHash("sha256").update("click.mail.test\n").digest("hex")};
// Imported element hiding: one rule scoped to site-a.test (the worker sends it to that site's pages only) and one generic.
const cosmeticText = "site-a.test##.eg-imported-scoped\n##.eg-imported-generic\n";
const cosmeticFixtureSource = {...FILTER_LISTS.find(spec => spec.id === "easylist"), name: "Synthetic cosmetic fixture", url: "fixture://cosmetic", stale: false,
  version: "synthetic-cosmetic", fetched_at: Date.now() / 1000, sha256: crypto.createHash("sha256").update(cosmeticText).digest("hex")};
const built = build({out: path.join(work, "dist"), lists, filters: {"adguard-clickthroughs": {text: "click.mail.test\n", source: bounceFixtureSource},
  easylist: {text: cosmeticText, source: cosmeticFixtureSource}}, learned: loadLearnedFeeds(path.join(here, "../fixtures/learned"))});
const ext = path.join(work, "dist", "chrome");
console.log(`built ${built.build} in ${Date.now() - t0} ms: ${Object.entries(built.lists).map(([k, v]) => `${k} ${v.domains}`).join(", ")}`);

// ---- fixture server ------------------------------------------------------------------
const hits = [];
const networkLearnPosts = []; // an impostor proxy must never receive browsing aggregates
const learnPosts = []; // batches accepted by the isolated native-bridge fixture
let learnStatus = 204;
let healthGuard = "egress-guard";   // what the proxy answering egress-guard.invalid/health calls itself
let port = 0;
const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://fixture");
  const host = (req.headers.host || "").replace(/:\d+$/, "");
  hits.push({host, path: url.pathname, query: url.search, gpc: req.headers["sec-gpc"] || null, cookie: req.headers.cookie || null, referer: req.headers.referer || null});
  if (host === "go.bounce.test") {   // an unlisted redirector that sets its own id on the way through
    res.writeHead(302, {location: url.searchParams.get("u") || "http://functional.mail.test/cookie-control", "cache-control": "no-store", "set-cookie": "eg_bt=synthetic; Path=/; Max-Age=86400; SameSite=Lax"});
    res.end(); return;
  }
  if ((host === "click.mail.test" || host === "click.sendgrid.net") && url.pathname === "/" || host === "functional.mail.test" && url.pathname === "/cookie-control") {
    res.writeHead(200, {"content-type": "text/html", "cache-control": "no-store", "set-cookie": "eg_eval_set=synthetic; Path=/; SameSite=Lax", "referrer-policy": "unsafe-url"});
    res.end("<!doctype html><title>Functional cookie control</title><p>original request completed</p>"); return;
  }
  if (host === "egress-guard.invalid" && url.pathname === "/health" && req.method === "GET") {
    res.writeHead(200, {"content-type": "application/json", "cache-control": "no-store"}); res.end(JSON.stringify({guard: healthGuard, ready: true})); return;
  }
  if (host === "egress-guard.invalid" && url.pathname === "/learn" && req.method === "POST") {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => { networkLearnPosts.push({bytes: Buffer.byteLength(body), type: req.headers["content-type"], body}); res.writeHead(learnStatus); res.end(); });
    return;
  }
  const send = (code, type, body) => { res.writeHead(code, {"content-type": type, "cache-control": "no-store"}); res.end(body); };
  if (host === "malware-fixture.test" && url.pathname === "/landing") {
    return send(200, "text/html; charset=utf-8", `<!doctype html><title>Landing</title><p id="landing">landing</p>
<img id="asset" src="/landing-asset.png"><img id="pixel" src="http://pixel.tracker-fixture.test:${port}/landing-pixel.gif">
<img id="other-threat" src="http://phish.example:${port}/other-threat.gif"><iframe src="http://phish.example:${port}/other-threat-frame"></iframe>`);
  }
  if (url.pathname === "/article") return send(200, "text/html; charset=utf-8", fs.readFileSync(path.join(fixtureDir, "index.html")));
  if (url.pathname === "/imported-cosmetic") return send(200, "text/html; charset=utf-8", '<!doctype html><title>imported</title><div id="scoped" class="eg-imported-scoped">Ad</div><div id="generic" class="eg-imported-generic">Ad</div><p id="text">Text</p>');
  if (url.pathname === "/static/app.js") return send(200, "text/javascript", fs.readFileSync(path.join(fixtureDir, "static/app.js")));
  if (url.pathname === "/static/site.css") return send(200, "text/css", fs.readFileSync(path.join(fixtureDir, "static/site.css")));
  if (url.pathname === "/api/session") return send(200, "text/plain", "ok");
  // window.name and a page's own meta referrer (page-hygiene.js).
  if (url.pathname === "/name-set") return send(200, "text/html; charset=utf-8", `<!doctype html><title>Name</title><script>window.name = "eg-id-42"; addEventListener("load", () => setTimeout(() => location.href = new URL(location.href).searchParams.get("to"), 50));</script>`);
  if (url.pathname === "/name-read") return send(200, "text/html; charset=utf-8", `<!doctype html><title>Read</title><script>document.title = "name:" + window.name;</script>`);
  if (url.pathname === "/meta-referrer") return send(200, "text/html; charset=utf-8", `<!doctype html><head><meta name="referrer" content="unsafe-url"><title>Meta</title></head><img src="http://functional.mail.test/referrer-check?meta=1"><script>addEventListener("load", () => { new Image().src = "http://functional.mail.test/referrer-check?meta=2"; });</script>`);
  if (url.pathname === "/collect") return send(204, "text/plain", "");
  // Ad-block recovery served under a domain no list names, answering as Admiral's server does, and a control beside it.
  if (url.pathname === "/recovery") return send(200, "text/html; charset=utf-8", `<!doctype html><title>Recovery</title><script src="http://rotating-fixture.test:${port}/loader.js"></script><script src="http://rotating-fixture.test:${port}/plain.js"></script><p id="done">done</p>`);
  if (host === "rotating-fixture.test") {
    res.writeHead(200, {"content-type": "text/javascript", "cache-control": "no-store", server: url.pathname === "/loader.js" ? "hoothoot/1" : "nginx"});
    return res.end(url.pathname === "/loader.js" ? "window.__recovery = 1;" : "window.__plain = 1;");
  }
  if (url.pathname === "/learn-page") {
    return send(200, "text/html; charset=utf-8", `<!doctype html><title>Learn</title><p>${host}</p><img id="lp" src="http://learnme-tracker.test:${port}/p.gif?uid=a8F3kQ29xZ7mP4wL1vR6&v=1">`);
  }
  if (url.pathname === "/fp-page") {
    // A third-party script stores its id on the site's own domain, then sends it home (a first-party tracking cookie).
    return send(200, "text/html; charset=utf-8", `<!doctype html><title>FP</title><p>${host}</p><script src="http://fp-tracker.test:${port}/fp.js"></script>`);
  }
  if (host === "fp-tracker.test" && url.pathname === "/fp.js") {
    return send(200, "text/javascript", `(function () { var m = document.cookie.match(/(?:^|; )_egfp=([^;]+)/);
var v = m ? m[1] : "egfp." + Math.random().toString(36).slice(2, 12) + "Z" + Date.now().toString(36) + "Q9x";
document.cookie = "_egfp=" + v + "; path=/; max-age=31536000";
setTimeout(function () { var i = new Image(); i.id = "fp-sent"; i.src = "http://fp-tracker.test:${port}/c.gif?fp=" + encodeURIComponent(v); document.body.appendChild(i); }, 400); })();`);
  }
  if (url.pathname === "/url-page") {
    // An address only the (fixture) classifier knows, and a control on the same host it does not name.
    return send(200, "text/html; charset=utf-8", `<!doctype html><title>URL</title><p>${host}</p><img id="lu" src="http://learned-url.test/collect/v9?e=1"><img id="lc" src="http://learned-url.test/control.gif">`);
  }
  if (url.pathname === "/consent-accepted") {
    res.writeHead(200, {"content-type": "text/html; charset=utf-8", "cache-control": "no-store",
      "set-cookie": `OptanonConsent=isGpcEnabled=0&datestamp=Mon+Dec+01+2026&version=202409.1.0&interactionCount=1&groups=${encodeURIComponent("C0001:1,C0002:1,C0004:1")}&AwaitingReconsent=false; Path=/; Max-Age=86400`});
    return res.end("<!doctype html><title>Accepted earlier</title><p>page</p>");
  }
  if (url.pathname === "/consent-banner") {
    return send(200, "text/html; charset=utf-8", `<!doctype html><title>Banner</title><p>Article text.</p>
<div id="cookie-banner" class="cookie-consent-banner" role="dialog" aria-label="Cookie consent" style="position:fixed;bottom:0;left:0;right:0;padding:16px;background:#fff;border-top:1px solid #000;z-index:9999">
<p>We use cookies to improve your experience and for analytics and advertising. You can accept or reject them.</p>
<button id="accept" onclick="window.__choice='accept';document.getElementById('cookie-banner').remove()">Accept all cookies</button>
<button id="reject" onclick="window.__choice='reject';document.getElementById('cookie-banner').remove()">Reject all</button></div>`);
  }
  if (url.pathname === "/consent-scripted-accept") {
    return send(200, "text/html; charset=utf-8", `<!doctype html><title>Scripted</title><div id="cookie-notice" class="cookie-banner" style="position:fixed;bottom:0">We use cookies.
<button id="accept" onclick="window.__accepted=(window.__accepted||0)+1">Accept</button></div>
<script>setTimeout(() => document.getElementById('accept').click(), 800);</script>`);
  }
  if (/\.(gif|png)$/.test(url.pathname)) return send(200, "image/gif", Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64"));
  return send(404, "text/plain", "not found");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
port = server.address().port;
const FIXTURE_HOSTS = ["publisher.example", "metrics.publisher.example", "tracker-fixture.test", "pixel.tracker-fixture.test",
  "malware-fixture.test", "clean-fixture.test", "phish.example", "site-a.test", "site-b.test", "site-c.test", "site-d.test",
  "learnme-tracker.test", "consent.test", "site-e.test", "dest-1.test", "dest-2.test", "dest-3.test", "dest-4.test",
  "fp-a.test", "fp-b.test", "fp-c.test", "fp-d.test", "fp-e.test", "fp-tracker.test", "url-a.test", "url-b.test", "url-c.test",
  "rotating-fixture.test"];
// Served on the fixture port under their portless addresses and expected to be reached: the local guard's learning
// endpoint, and a host whose learned address rules (exact host and path) are tested.
const PORT_FIXTURES = ["egress-guard.invalid", "learned-url.test"];
// Email click-tracker hosts are served on the fixture port under their real (portless) addresses. None may be reached.
const PORT_MAPPED = ["r1.us-east-2.awstrack.me", "links.mail.test", "news.substack.com", "click.mail.test", "spark.mail.test", "functional.mail.test", "click.sendgrid.net", "go.bounce.test"];

// ---- headless Chrome over the DevTools pipe --------------------------------------------
const profile = path.join(work, "profile");
fs.mkdirSync(profile);
stockProfile(profile);   // stock cookie settings, whatever Chrome policies this Mac has
const child = spawn(chromeBin, [
  "--headless", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
  "--disable-sync", "--disable-domain-reliability", "--disable-client-side-phishing-detection", "--no-pings",
  "--metrics-recording-only", "--disable-breakpad", "--no-proxy-server", "--password-store=basic", "--use-mock-keychain",
  "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,OptimizationHints,MediaRouter,Translate",
  `--host-resolver-rules=${[...PORT_MAPPED, ...PORT_FIXTURES].map((h) => `MAP ${h} 127.0.0.1:${port}`).join(", ")}, ${FIXTURE_HOSTS.map((h) => `MAP ${h} 127.0.0.1`).join(", ")}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`,
  "--window-size=1280,900", "about:blank",
], {stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], detached: true});
let stderr = "";
child.stderr.on("data", (d) => { stderr += d; });
const toChrome = child.stdio[3], fromChrome = child.stdio[4];
let inbox = Buffer.alloc(0), nextId = 0;
const waiting = new Map();
fromChrome.on("data", (chunk) => {
  inbox = Buffer.concat([inbox, chunk]);
  let end;
  while ((end = inbox.indexOf(0)) >= 0) {
    const msg = JSON.parse(inbox.subarray(0, end).toString("utf8"));
    inbox = inbox.subarray(end + 1);
    if (msg.id && waiting.has(msg.id)) { const w = waiting.get(msg.id); waiting.delete(msg.id); msg.error ? w.reject(new Error(`${msg.error.message} ${msg.error.data || ""}`)) : w.resolve(msg.result); }
  }
});
const cdp = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++nextId;
  const timer = setTimeout(() => { waiting.delete(id); reject(new Error(`${method} timed out`)); }, 60000);
  waiting.set(id, {resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); }});
  toChrome.write(JSON.stringify({id, method, params, ...(sessionId ? {sessionId} : {})}) + "\0");
});
async function evaluate(sessionId, expression) {
  const r = await cdp("Runtime.evaluate", {expression, awaitPromise: true, returnByValue: true}, sessionId);
  if (r.exceptionDetails) throw new Error(`evaluate: ${r.exceptionDetails.exception ? r.exceptionDetails.exception.description : r.exceptionDetails.text}`);
  return r.result.value;
}
async function until(sessionId, expression, label, ms = 25000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { try { if (await evaluate(sessionId, expression)) return true; } catch {} await sleep(150); }
  check(label, false, "timed out");
  return false;
}
async function navigate(sessionId, url) {
  await cdp("Page.navigate", {url}, sessionId);
  await sleep(300);
  await until(sessionId, "document.readyState === 'complete'", `loaded ${url}`);
}
async function click(sessionId, selector) {
  const box = await evaluate(sessionId, `(async () => { const node = document.querySelector(${JSON.stringify(selector)}); node.scrollIntoView({block:'center',inline:'center',behavior:'instant'}); await new Promise(requestAnimationFrame); const r = node.getBoundingClientRect(); const x=r.left+r.width/2,y=r.top+r.height/2; const hit=document.elementFromPoint(x,y); return {x,y,width:r.width,height:r.height,hit:hit===node||node.contains(hit)}; })()`);
  if (!box.width || !box.height || !box.hit) throw new Error(`Native click target is hidden or occluded: ${selector}`);
  await cdp("Input.dispatchMouseEvent", {type: "mouseMoved", x: box.x, y: box.y}, sessionId);
  for (const type of ["mousePressed", "mouseReleased"]) await cdp("Input.dispatchMouseEvent", {type, x: box.x, y: box.y, button: "left", clickCount: 1}, sessionId);
}
async function screenshot(sessionId, file, width) {
  await cdp("Emulation.setDeviceMetricsOverride", {width, height: 600, deviceScaleFactor: 2, mobile: false}, sessionId);
  await sleep(600);
  const height = await evaluate(sessionId, "Math.ceil(Math.max(document.documentElement.scrollHeight, document.body.scrollHeight))");
  await cdp("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: 2, mobile: false}, sessionId);
  await sleep(200);
  const {data} = await cdp("Page.captureScreenshot", {format: "png"}, sessionId);
  fs.writeFileSync(file, Buffer.from(data, "base64"));
  console.log(`screenshot ${file}`);
}

const PAGE = `http://publisher.example:${port}/article`;
const CONTROL = `http://127.0.0.1:${port}/article`;
const pageReady = "document.getElementById('fixture-status')?.textContent === 'session:ok'";
const shown = (id) => `(() => { const n = document.getElementById('${id}'); return Boolean(n) && getComputedStyle(n).display !== 'none'; })()`;
async function waitFor(fn, ms = 20000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await sleep(200); }
  return false;
}
const hitPaths = () => hits.map((h) => `${h.host}${h.path}`);
const loadImages = (sessionId, urls) => evaluate(sessionId, `Promise.all(${JSON.stringify(urls)}.map((u) => new Promise((r) => { const i = new Image(); i.onload = () => r('ok'); i.onerror = () => r('error'); i.src = u; })))`);

let swEval = null;
try {
  const started = Date.now();
  const version = await cdp("Browser.getVersion");
  console.log(`${version.product}, headless, up in ${Date.now() - started} ms`);
  const loaded = await cdp("Extensions.loadUnpacked", {path: ext});
  check("extension loads unpacked over the DevTools pipe with its fixed id", loaded.id === built.extensionId, loaded.id);
  const id = loaded.id;

  // Service worker session. The worker can restart (install, idle); re-attach and retry when it does.
  let sw = null;
  const attachWorker = async () => {
    for (let i = 0; i < 50; i++) {
      const {targetInfos} = await cdp("Target.getTargets");
      const t = targetInfos.find((x) => x.type === "service_worker" && x.url === `chrome-extension://${id}/background.js`);
      if (t) return (await cdp("Target.attachToTarget", {targetId: t.targetId, flatten: true})).sessionId;
      await sleep(200);
    }
    return null;
  };
  swEval = async (expression) => {
    for (let attempt = 1; ; attempt++) {
      try {
        if (!sw) sw = await attachWorker();
        return await evaluate(sw, expression);
      } catch (error) {
        if (attempt >= 3 || !/not found|No session|detached/i.test(error.message)) throw error;
        console.log(`note: service worker call retried (${error.message.split("\n")[0]})`);
        sw = null;
      }
    }
  };
  sw = await attachWorker();
  check("service worker started", Boolean(sw));
  check("service worker script initialised", await waitFor(async () => (await swEval("typeof __EGBackground")) === "object", 30000));
  await swEval("__EGBackground.ready.then(() => true)");
  const commissioning = await swEval("__EGBackground.protection.ready");
  const commissioningRules = await swEval("chrome.declarativeNetRequest.getEnabledRulesets()");
  const commissioningBadge = await swEval("chrome.action.getBadgeText({})");
  check("Mac protection never reported: emergency off, normal badge", commissioning.state === "UNKNOWN" &&
    commissioning.witnessSeenAt === undefined && commissioning.emergency === false && commissioning.badgeRed === false &&
    !commissioningRules.includes("emergency") && commissioningBadge !== "!");
  // Browser-side transport fixture. The actual native process/store is exercised by test_learning_host.py.
  // The HTTP impostor below identifies as Egress Guard throughout; it must receive zero learning posts.
  await swEval(`(() => {
    globalThis.__nativePosts = []; globalThis.__nativeAccept = true; globalThis.__nativeAvailable = true;
    globalThis.__nativeProtection = "FULL"; globalThis.__nativeRealNow = Date.now.bind(Date);
    const contains = chrome.permissions.contains.bind(chrome.permissions);
    chrome.permissions.contains = p => p.permissions?.includes('nativeMessaging') ? Promise.resolve(true) : contains(p);
    chrome.runtime.sendNativeMessage = async (host, message) => {
      if (host !== 'org.egress_guard.learning' || !__nativeAvailable) throw new Error('fixture native host unavailable');
      if (message.command === 'capabilities') return {schema:1,ok:true,product:'egress-guard',transport:'native',learning:true};
      if (message.command === 'protection-state') {
        const observed = __nativeRealNow()/1000;
        return {schema:1,ok:true,state:__nativeProtection,observed_at:observed,expires_at:observed+120};
      }
      if (message.command !== 'ingest' || !__nativeAccept) return {schema:1,ok:false};
      const body = JSON.stringify(message.batch);
      __nativePosts.push({body,bytes:new TextEncoder().encode(body).length,type:'application/json'});
      return {schema:1,ok:true};
    };
  })()`);
  const readNativePosts = async () => { const posts = await swEval('__nativePosts'); learnPosts.splice(0, learnPosts.length, ...posts); };
  const enabled = await swEval("chrome.declarativeNetRequest.getEnabledRulesets()");
  check("static rulesets enabled: threats, trackers, cname, params", ["threats", "trackers", "cname", "params"].every((r) => enabled.includes(r)), enabled.join(","));
  // First install: the welcome page opens by itself and reports Chrome's own answer about the lists.
  let welcomeTarget = null;
  await waitFor(async () => Boolean(welcomeTarget = (await cdp("Target.getTargets")).targetInfos.find((t) => t.type === "page" && t.url === `chrome-extension://${id}/welcome.html`)), 10000);
  let welcomeWord = null;
  if (welcomeTarget) {
    const welcome = (await cdp("Target.attachToTarget", {targetId: welcomeTarget.targetId, flatten: true})).sessionId;
    await waitFor(async () => /Protection is (partly )?on/.test(await evaluate(welcome, "document.getElementById('check-word').textContent")), 10000);
    welcomeWord = await evaluate(welcome, "[document.getElementById('check-word').textContent, document.getElementById('check-fact').textContent].join(' | ')");
    if (shots) fs.mkdirSync(shots, {recursive: true});
    if (shots) for (const [width, name] of [[1440, "welcome-1440"], [390, "welcome-390"]]) await screenshot(welcome, path.join(shots, `${name}.png`), width);
    await cdp("Target.closeTarget", {targetId: welcomeTarget.targetId});
  }
  check("first install opens the welcome page, which reports every block list on from Chrome's read-back", /^Confirmed by Chrome \| Flypaper now blocks [\d.,]+( million)? known ad, tracker and malware addresses in Chrome\./.test(welcomeWord || ""), welcomeWord || "no welcome tab");
  const available = await swEval("chrome.declarativeNetRequest.getAvailableStaticRuleCount()");
  check("static rule budget left after the lists", available > 0, `${available} rules still available`);
  if (realFeeds) {
    const outcome = await swEval(`Promise.all([
      chrome.declarativeNetRequest.testMatchOutcome({url: "https://${fixtureLists.trackers.names[0]}/x.js", type: "script", initiator: "https://news.example"}),
      chrome.declarativeNetRequest.testMatchOutcome({url: "https://${lists.trackers.names[Math.floor(lists.trackers.names.length / 2)]}/x.js", type: "script", initiator: "https://news.example"}),
      chrome.declarativeNetRequest.testMatchOutcome({url: "https://${lists.threats.names[Math.floor(lists.threats.names.length / 3)]}/", type: "main_frame"}),
    ]).then((r) => r.map((x) => x.matchedRules.map((m) => m.rulesetId).join("+")))`);
    check("real lists: Chrome matches a mid-list tracker and threat domain", outcome[1] === "trackers" && outcome[2] === "threats", JSON.stringify(outcome));
  }

  // Seed the fixture's user rules through the same store API the popup uses.
  const rules = JSON.parse(fs.readFileSync(path.join(fixtureDir, "rules.json"), "utf8")).rules;
  const dynamic = await swEval(`(async () => { for (const r of ${JSON.stringify(rules)}) if (!__EGBackground.store.rules.some((x) => x.id === r.id)) await __EGBackground.store.addRule(r); await __EGBackground.sync(); return (await chrome.declarativeNetRequest.getDynamicRules()).length; })()`);
  check("user request rule compiled to a dynamic rule", dynamic === 1, String(dynamic));

  const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
  const page = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
  await cdp("Page.enable", {}, page);
  await cdp("Runtime.enable", {}, page);

  if (!argv.includes("--email-only") && !protectionOnly) {
  // Control: on an IP origin the user rule's site does not apply, so /collect is sent.
  hits.length = 0;
  await navigate(page, CONTROL);
  await until(page, pageReady, "control page loaded");
  check("control: /collect reaches the server outside the rule's site", await waitFor(() => hits.some((h) => h.path === "/collect")));

  // Ad-block recovery on a domain nobody listed: the answer's server header stops the script before it runs.
  hits.length = 0;
  await navigate(page, `http://publisher.example:${port}/recovery`);
  await until(page, "window.__plain === 1 && Boolean(document.getElementById('done'))", "recovery page loaded with the control script");
  check("ad-recovery: a script answered by Admiral's server never runs; its neighbour does",
    await evaluate(page, "window.__recovery === undefined && window.__plain === 1") && hits.some((h) => h.host === "rotating-fixture.test" && h.path === "/loader.js"));

  // Imported element hiding: the site-scoped rule comes from the worker with the page's rules, only on its site.
  await navigate(page, `http://site-a.test:${port}/imported-cosmetic`);
  const onSite = await until(page, `getComputedStyle(document.getElementById('scoped')).display === 'none' && getComputedStyle(document.getElementById('generic')).display === 'none'`, "imported rules hide on site-a.test");
  check("cosmetic: an imported site-scoped rule and a generic rule both hide on the rule's site", onSite && await evaluate(page, shown("text")));
  await navigate(page, `http://site-b.test:${port}/imported-cosmetic`);
  await until(page, `getComputedStyle(document.getElementById('generic')).display === 'none'`, "generic rule hides on site-b.test");
  await sleep(500);
  check("cosmetic: the site-scoped rule does not reach another site's page", await evaluate(page, shown("scoped")));

  // Publisher page: user rule blocks /collect; content loads; sponsored card hidden.
  hits.length = 0;
  await navigate(page, PAGE);
  const ready = await until(page, pageReady, "publisher page loaded with session XHR");
  await sleep(800);
  const paths = hits.map((h) => h.path);
  check("publisher: article, script, stylesheet and session XHR load", ready && ["/article", "/static/app.js", "/static/site.css", "/api/session"].every((p) => paths.includes(p)), paths.join(" "));
  check("publisher: /collect beacon never reaches the server (user rule, DNR dynamic)", !paths.includes("/collect"));
  await until(page, `getComputedStyle(document.getElementById('card-sponsored')).display === 'none'`, "sponsored card hidden");
  check("cosmetic: sponsored card hidden, organic cards and login form visible",
    !(await evaluate(page, shown("card-sponsored"))) && (await evaluate(page, shown("card-organic-1"))) && (await evaluate(page, shown("login"))));

  // Built-in lists: tracker and disguised tracker requests never leave; a clean host loads.
  hits.length = 0;
  const outcomes = await loadImages(page, [`http://pixel.tracker-fixture.test:${port}/pixel.gif`, `http://metrics.publisher.example:${port}/m.gif`,
    `http://clean-fixture.test:${port}/ok.gif`]);
  await sleep(300);
  check("lists: listed tracker image is blocked before sending", outcomes[0] === "error" && !hitPaths().includes("pixel.tracker-fixture.test/pixel.gif"), outcomes.join(","));
  check("lists: CNAME-cloaked tracker host is blocked", outcomes[1] === "error" && !hitPaths().includes("metrics.publisher.example/m.gif"));
  check("lists: unlisted host loads (control)", outcomes[2] === "ok" && hitPaths().includes("clean-fixture.test/ok.gif"));

  // What the popup will show for this tab.
  const tabId = await swEval(`chrome.tabs.query({url: "http://publisher.example/*"}).then((t) => t[0].id)`);
  const popupSender = `{id: chrome.runtime.id, url: chrome.runtime.getURL("popup.html")}`;
  const want = ["trackers:pixel.tracker-fixture.test/pixel.gif", "cname:metrics.publisher.example/m.gif", "user:publisher.example/collect"];
  let blockedLists = [];
  const logged = await waitFor(async () => {
    const state = await swEval(`__EGBackground.handle({type: "popup-state", tabId: ${tabId}, tabUrl: ${JSON.stringify(PAGE)}}, ${popupSender})`);
    blockedLists = [...new Set(state.blocked.map((b) => `${b.list}:${b.host}${b.path}`))];
    return want.every((x) => blockedLists.includes(x));
  });
  check("popup state lists blocked requests with their list", logged, blockedLists.join(" "));
  {
    // The same matches add to this week's total (core/weekly.js), written to this profile with no site in it.
    let stored = null, total = 0;
    const counted = await waitFor(async () => {
      total = (await swEval(`__EGBackground.handle({type: "popup-state", tabId: ${tabId}, tabUrl: ${JSON.stringify(PAGE)}}, ${popupSender}).then((s) => s.week.blocked)`)) || 0;
      stored = await swEval(`chrome.storage.local.get("egressGuardWeek").then((r) => JSON.stringify(r.egressGuardWeek || null))`);
      return total >= want.length && /"blocked":/.test(stored || "");
    });
    check("this week: Chrome's rule matches add to the blocked total, stored with no site", counted && !/fixture|publisher/.test(stored), `${total} ${stored}`);
  }

  // Exception: allow the tracker pixel on this site for 15 minutes; it must beat the static list.
  const exc = await swEval(`__EGBackground.handle({type: "add-exception", tabId: ${tabId}, tabUrl: ${JSON.stringify(PAGE)}, host: "pixel.tracker-fixture.test", path: "/pixel.gif", resourceType: "image", minutes: 15}, ${popupSender})`);
  check("exception accepted", exc.ok === true, JSON.stringify(exc.error || ""));
  hits.length = 0;
  const after = await loadImages(page, [`http://pixel.tracker-fixture.test:${port}/pixel.gif?again=1`, `http://pixel.tracker-fixture.test:${port}/other.gif`]);
  await sleep(300);
  check("exception: the excepted tracker endpoint now loads (beats the static list by priority)", after[0] === "ok" && hitPaths().includes("pixel.tracker-fixture.test/pixel.gif"), after.join(","));
  check("exception: another path on the same tracker host stays blocked", after[1] === "error" && !hitPaths().includes("pixel.tracker-fixture.test/other.gif"));

  {
    // The popup on this page, as Chrome lays it out: the reasons, and the level control above the 520 px fold even
    // with the reduced-cause line showing (this fixture build is reduced).
    if (shots) fs.mkdirSync(shots, {recursive: true});
    const pop = (await cdp("Target.attachToTarget", {targetId: (await cdp("Target.createTarget", {url: "about:blank"})).targetId, flatten: true})).sessionId;
    await cdp("Page.enable", {}, pop);
    for (const scheme of shots ? ["light", "dark"] : ["light"]) {
      await cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]}, pop);
      await cdp("Emulation.setDeviceMetricsOverride", {width: 360, height: 600, deviceScaleFactor: 1, mobile: false}, pop);
      await navigate(pop, `chrome-extension://${id}/popup.html?tab=${tabId}`);
      await until(pop, "Number(document.getElementById('blocked-count').textContent) > 0 && Boolean(document.querySelector('#exceptions li')) && document.getElementById('hidden').textContent.length > 0", "popup rendered blocked items");
      await sleep(300);
      if (scheme === "light") {
        const layout = await evaluate(pop, `JSON.stringify({reasons: [...document.querySelectorAll('#stopped li .line1')].map((n) => n.textContent),
          cause: document.getElementById('cause').hidden ? null : document.getElementById('cause-text').textContent,
          control: Math.round(document.getElementById('modes').getBoundingClientRect().bottom)})`).then(JSON.parse);
        check("popup: what was stopped is named by reason, and the level control is above the fold", layout.reasons.includes("Ads and trackers") &&
          Boolean(layout.cause) && layout.control <= 520, JSON.stringify(layout));
      }
      if (shots) await screenshot(pop, path.join(shots, `popup-${scheme}.png`), 360);
    }
    await cdp("Target.closeTarget", {targetId: (await cdp("Target.getTargets")).targetInfos.find((t) => t.url.includes("popup.html")).targetId});
  }

  // Tracking parameters are stripped from navigations; other parameters stay.
  hits.length = 0;
  await navigate(page, `${PAGE}?utm_source=news&id=7&fbclid=abc&gclid=x`);
  await until(page, pageReady, "page with tracking parameters loaded");
  const articleHit = hits.find((h) => h.path === "/article");
  const href = await evaluate(page, "location.href");
  check("params: utm_*, fbclid and gclid removed before the request; id kept", articleHit && articleHit.query === "?id=7" && href.endsWith("/article?id=7"), `${articleHit && articleHit.query} ${href}`);

  // Threat navigation lands on the local warning page; the site is never contacted.
  hits.length = 0;
  const THREAT = `http://malware-fixture.test:${port}/landing`;
  await navigate(page, THREAT);
  const onWarning = await until(page, `location.href.startsWith("chrome-extension://${id}/warning.html")`, "threat navigation redirected to the warning page");
  await until(page, `document.getElementById('list').textContent.includes('HaGeZi')`, "warning page shows the list");
  const warnText = await evaluate(page, "document.body.innerText");
  check("threat: warning page names the host and the list", onWarning && warnText.includes("malware-fixture.test") && /malware and phishing/i.test(warnText) && /HaGeZi Threat Intelligence/.test(warnText), warnText.split("\n").slice(0, 8).join(" | "));
  check("threat: the flagged site received no request", !hits.some((h) => h.host === "malware-fixture.test"));
  if (shots) {
    for (const scheme of ["light", "dark"]) {
      await cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]}, page);
      await screenshot(page, path.join(shots, `warning-${scheme}.png`), 760);
    }
    await screenshot(page, path.join(shots, "warning-dark-390.png"), 390);
    await cdp("Emulation.clearDeviceMetricsOverride", {}, page);
  }

  // The worker refuses a continue for an address other than the one the page shows.
  const mismatch = await evaluate(page, `chrome.runtime.sendMessage({type: "continue-once", url: "http://phish.example:${port}/"})`);
  check("continue once: a request naming another address than the page shows is refused", /changed/.test(mismatch && mismatch.error || ""), JSON.stringify(mismatch));

  // "Continue once" needs a deliberate two-step real click. Only the exact-host navigation is permitted;
  // the page's resources retain all threat/tracker blocks and the navigation strips cookies and its referrer.
  await click(page, "#reveal");
  await sleep(200);
  await click(page, "#continue");
  const continued = await until(page, `location.href === ${JSON.stringify(THREAT)} && document.readyState === 'complete'`, "continue navigates to the site");
  const landed = await waitFor(() => hitPaths().includes("malware-fixture.test/landing"));
  check("continue once: the exact-host page loads, its threat-listed assets remain blocked", continued && landed && !hitPaths().includes("malware-fixture.test/landing-asset.png"), hitPaths().join(" "));
  check("continue once: trackers on that page stay blocked", !hitPaths().includes("pixel.tracker-fixture.test/landing-pixel.gif"));
  check("continue once: another threat-listed host on that page stays blocked (image and frame)", !hits.some((h) => h.host === "phish.example"), hitPaths().join(" "));
  const sessionCount = () => swEval("chrome.declarativeNetRequest.getSessionRules().then((r) => r.filter((x) => [EGDnr.PRIORITY.continue, EGDnr.PRIORITY.continueHeaders].includes(x.priority)).length)");
  const sessionRules = await sessionCount();
  const types = await swEval("chrome.declarativeNetRequest.getSessionRules().then((r) => [...new Set(r.filter((x) => [EGDnr.PRIORITY.continue, EGDnr.PRIORITY.continueHeaders].includes(x.priority)).map((x) => x.action.type))].sort().join())");
  check("continue once: navigation allow plus independent header sanitation", sessionRules === 2 && types === "allow,modifyHeaders", `${sessionRules} ${types}`);

  // Leaving the site ends the exception; coming back shows the warning again.
  await navigate(page, PAGE);
  check("continue once: exception removed after leaving the site", await waitFor(async () => (await sessionCount()) === 0));
  hits.length = 0;
  await navigate(page, THREAT);
  const again = await until(page, `location.href.startsWith("chrome-extension://${id}/warning.html")`, "warning shown again");
  check("continue once: returning later is blocked again", again && !hits.some((h) => h.host === "malware-fixture.test"));

  // ---- cross-site tracker learning: no list names learnme-tracker.test; its behaviour does --------------------------
  // Every learned decision starts in shadow and earns each tier with a clean week (core/tiers.js). The check moves the
  // learning clock with __EGBackground.learning.age(days) and runs the periodic pass (tick) instead of waiting a week.
  const POPUP = `{id: chrome.runtime.id, url: "chrome-extension://" + chrome.runtime.id + "/popup.html"}`;
  const week = () => swEval("__EGBackground.learning.age(8).then(() => __EGBackground.learning.tick())");
  const decision = (key) => swEval(`__EGBackground.learning.state().tiers.decisions[${JSON.stringify(key)}] || null`);
  const visit = async (url, settle = 600) => { await navigate(page, url); await sleep(settle); };
  const reached = (host, pathPart = "") => hits.some((h) => h.host === host && h.path.includes(pathPart));
  await swEval("__EGBackground.learning.loaded()");
  hits.length = 0;
  for (const site of ["site-a.test", "site-b.test", "site-c.test"]) {
    await navigate(page, `http://${site}:${port}/learn-page`);
    await until(page, "document.getElementById('lp') && document.getElementById('lp').complete", `learn page on ${site}`);
  }
  check("learner: an unlisted tracker is reached from the first three sites", hits.filter((h) => h.host === "learnme-tracker.test").length === 3, hitPaths().join(" "));
  const learnedRules = () => swEval(`chrome.declarativeNetRequest.getDynamicRules().then((r) => r.filter((x) => x.id >= 800000 && x.id < 810000).map((x) => x.action.type + ":" + (x.condition.requestDomains || []).join("+")))`);
  await waitFor(async () => Boolean(await decision("party:learnme-tracker.test")), 15000);
  hits.length = 0;
  await visit(`http://site-d.test:${port}/learn-page`);
  const shadowParty = await decision("party:learnme-tracker.test");
  check("tiers: a newly learned tracker starts in shadow: no rule, it still loads on a fourth site, and the shadow firing is counted",
    shadowParty && shadowParty.tier === "T0" && (shadowParty.hits.T0 || 0) >= 1 && (await learnedRules()).length === 0 && reached("learnme-tracker.test"),
    JSON.stringify({tier: shadowParty && shadowParty.tier, hits: shadowParty && shadowParty.hits, rules: await learnedRules()}));
  await week();
  check("tiers: after a clean week in shadow it only loses its cookies (T1)",
    await waitFor(async () => JSON.stringify(await learnedRules()) === JSON.stringify(["modifyHeaders:learnme-tracker.test"]), 10000), JSON.stringify(await learnedRules()));
  await visit(`http://site-e.test:${port}/learn-page`);
  await week();
  check("learner: the same identifier from three sites becomes a dynamic block rule",
    await waitFor(async () => (await learnedRules()).includes("block:learnme-tracker.test"), 15000), JSON.stringify(await learnedRules()));
  hits.length = 0;
  await visit(`http://site-d.test:${port}/learn-page`);
  check("learner: the learned tracker is blocked on a fourth site", hits.some((h) => h.host === "site-d.test") && !reached("learnme-tracker.test"), hitPaths().join(" "));
  // The user reloads the page within five seconds of that block: the page probably broke, so the rule lifts there at once.
  await cdp("Page.reload", {}, page);
  await sleep(300);
  await until(page, "document.readyState === 'complete'", "reload on site-d");
  const lifted = await waitFor(async () => (await swEval(`chrome.declarativeNetRequest.getDynamicRules().then((r) => r.filter((x) => x.id >= 800000 && x.id < 810000 && x.action.type === "block").flatMap((x) => x.condition.excludedTopDomains || []))`)).includes("site-d.test"), 10000);
  hits.length = 0;
  await visit(`http://site-d.test:${port}/learn-page?after-reload=1`);
  const onD = reached("learnme-tracker.test");
  hits.length = 0;
  await visit(`http://site-e.test:${port}/learn-page?after-reload=1`);
  check("tiers: a reload within 5 s of a block lifts the learned rule on that site at once; it keeps acting elsewhere",
    lifted && onD && !reached("learnme-tracker.test"), JSON.stringify({lifted, onD, onE: reached("learnme-tracker.test")}));
  // Only the popup may undo a learned tracker (a page gets "Not allowed from a page.").
  const fromPage = await swEval(`__EGBackground.handle({type: "learner-undo", host: "learnme-tracker.test"}, {id: chrome.runtime.id})`);
  check("learner: a page cannot undo a learned tracker", /Not allowed/.test(fromPage && fromPage.error || ""), JSON.stringify(fromPage));
  const undone = await swEval(`__EGBackground.handle({type: "learner-undo", host: "learnme-tracker.test"}, ${POPUP})`);
  hits.length = 0;
  await visit(`http://site-e.test:${port}/learn-page?again=1`);
  check("learner: Allow undoes it for good", Boolean(undone && undone.ok) && reached("learnme-tracker.test"), JSON.stringify(undone));

  // ---- learned link decorations (PURL): an id that follows the user to three sites ----------------------------------
  const XID = "Qx7Lm2Pz9Rk4Tw8Vb3Nc";
  for (const dest of ["dest-1.test", "dest-2.test", "dest-3.test"]) await visit(`http://${dest}:${port}/landing?ck_xtid=${XID}&id=7`, 300);
  await waitFor(async () => Boolean(await decision("param:ck_xtid")), 10000);
  hits.length = 0;
  await visit(`http://dest-4.test:${port}/landing?ck_xtid=${XID}&id=7`, 300);
  const shadowHit = hits.find((h) => h.host === "dest-4.test");
  check("decorations: a parameter carrying the same id to three sites is learned, in shadow (the address keeps it)",
    (await decision("param:ck_xtid")) && shadowHit && shadowHit.query.includes("ck_xtid="), JSON.stringify({hit: shadowHit, d: await decision("param:ck_xtid")}));
  await week();
  const decoRules = await waitFor(async () => (await swEval(`chrome.declarativeNetRequest.getDynamicRules().then((r) => r.filter((x) => x.id >= 810000 && x.id < 820000).length)`)) === 2, 10000);
  hits.length = 0;
  await visit(`http://dest-4.test:${port}/landing?ck_xtid=${XID}&id=7&utm_source=mail`, 300);
  const cleaned = hits.find((h) => h.host === "dest-4.test");
  const decoRule = await swEval(`chrome.declarativeNetRequest.getDynamicRules().then((r) => r.find((x) => x.id === 810000))`);
  check("decorations: after a clean week the learned parameter is removed before the request by a removeParams rule (no regex), other parameters kept",
    decoRules && cleaned && cleaned.query === "?id=7" && !decoRule.condition.regexFilter && decoRule.action.redirect.transform.queryTransform.removeParams.includes("ck_xtid"),
    JSON.stringify({query: cleaned && cleaned.query, rule: decoRule && decoRule.condition}));

  // ---- first-party tracking cookies (CookieGraph-lite) ---------------------------------------------------------------
  const fpCookie = (site) => swEval(`chrome.cookies.getAll({domain: ${JSON.stringify(site)}}).then((j) => j.filter((c) => c.name === "_egfp").length)`);
  for (const site of ["fp-a.test", "fp-b.test", "fp-c.test"]) {
    await navigate(page, `http://${site}:${port}/fp-page`);
    await until(page, "document.getElementById('fp-sent') && document.getElementById('fp-sent').complete", `fp page on ${site}`);
  }
  await waitFor(async () => Boolean(await decision("cookie:_egfp")), 10000);
  await navigate(page, `http://fp-d.test:${port}/fp-page`);
  await until(page, "document.getElementById('fp-sent') && document.getElementById('fp-sent').complete", "fp page on fp-d");
  await sleep(500);
  const kept = await fpCookie("fp-d.test");
  check("first-party cookies: a cookie a third-party script sets on three sites and sends home is learned, in shadow (kept)",
    (await decision("cookie:_egfp")) && kept === 1, JSON.stringify({kept, d: await decision("cookie:_egfp")}));
  await week();
  await navigate(page, `http://fp-e.test:${port}/fp-page`);
  await until(page, "document.getElementById('fp-sent') && document.getElementById('fp-sent').complete", "fp page on fp-e");
  const gone = await waitFor(async () => (await fpCookie("fp-e.test")) === 0, 5000);
  check("first-party cookies: after a clean week it is deleted as soon as the script sets it (T1), and nothing is blocked",
    gone && (await evaluate(page, "document.getElementById('fp-sent').naturalWidth")) === 1, `cookie left: ${await fpCookie("fp-e.test")}`);

  // ---- learned addresses (offline classifier, compiled at build time into off-by-default rulesets) --------------------
  const loadUrlPage = async (site) => {
    await navigate(page, `http://${site}:${port}/url-page`);
    await until(page, "['lu', 'lc'].every((id) => document.getElementById(id).complete)", `url page on ${site}`);
  };
  const learnedSets = () => swEval(`Promise.all([chrome.declarativeNetRequest.getEnabledRulesets(), chrome.declarativeNetRequest.getDisabledRuleIds({rulesetId: "learned-browser-T2"})]).then(([on, off]) => ({on: on.filter((r) => r.startsWith("learned")), off}))`);
  const urlBefore = await learnedSets();
  hits.length = 0;
  await loadUrlPage("url-a.test");
  check("classifier: a learned address ships off and starts in shadow (it loads)",
    urlBefore.on.length === 0 && reached("learned-url.test", "/collect/v9") && (await decision("url:learned-url.test/collect/v9")).hits.T0 >= 1, JSON.stringify(urlBefore));
  await week();
  await loadUrlPage("url-a.test");
  await week();
  const promoted = await learnedSets();
  hits.length = 0;
  await loadUrlPage("url-b.test");
  check("classifier: after two clean weeks its static rule is switched on alone (T2) and blocks the exact address; the host's other paths load",
    promoted.on.includes("learned-browser-T2") && !promoted.off.includes(1) && !reached("learned-url.test", "/collect/v9") && reached("learned-url.test", "/control.gif"),
    JSON.stringify({promoted, hits: hitPaths()}));
  // Two breakage signals within a week (a reload right after the block on one site, a pause on another) demote it everywhere.
  await loadUrlPage("url-a.test");
  await cdp("Page.reload", {}, page);
  await sleep(300);
  await until(page, "document.readyState === 'complete'", "reload on url-a");
  await waitFor(async () => ((await decision("url:learned-url.test/collect/v9")).off || []).includes("url-a.test"), 8000);
  const urlTab = await swEval(`chrome.tabs.query({url: "http://url-a.test/*"}).then((t) => t[0] && t[0].id)`);
  const suspect = await swEval(`__EGBackground.handle({type: "popup-state", tabId: ${urlTab}, tabUrl: "http://url-a.test:${port}/url-page"}, ${POPUP}).then((s) => s.suspect)`);
  check("breakage: a reload just after a block makes the popup name what was blocked",
    Boolean(suspect && suspect.hosts.includes("learned-url.test")), JSON.stringify(suspect));
  await loadUrlPage("url-b.test");
  await sleep(300);
  // The pause on url-b comes from Pause in the popup, which reloads the tab; that reload is not a breakage of its own.
  await evaluate(page, "window.__egBeforePause = 1");
  const pausedB = await swEval(`__EGBackground.handle({type: "pause-site", reload: true, tabId: ${urlTab}, tabUrl: "http://url-b.test:${port}/url-page"}, ${POPUP})`);
  const reloadedB = await waitFor(async () => (await evaluate(page, "document.readyState === 'complete' && window.__egBeforePause === undefined").catch(() => false)) === true, 8000);
  const afterB = await swEval(`__EGBackground.handle({type: "popup-state", tabId: ${urlTab}, tabUrl: "http://url-b.test:${port}/url-page"}, ${POPUP}).then((s) => ({paused: s.paused, suspect: s.suspect}))`);
  check("breakage: Pause reloads the tab, and the popup stops asking once the site is paused",
    Boolean(pausedB && pausedB.ok) && reloadedB && typeof afterB.paused === "number" && afterB.suspect === null, JSON.stringify({pausedB, reloadedB, afterB}));
  const demoted = await waitFor(async () => Boolean((await decision("url:learned-url.test/collect/v9")).demoted), 8000);
  hits.length = 0;
  await sleep(500);
  await loadUrlPage("url-c.test");
  const urlAfter = await learnedSets();
  check("tiers: two breakage signals in a week demote a decision everywhere (its rule is off again)",
    demoted && reached("learned-url.test", "/collect/v9") && urlAfter.on.length === 0, JSON.stringify({demoted, urlAfter}));
  await swEval(`__EGBackground.handle({type: "resume-site", tabUrl: "http://url-b.test:${port}/url-page"}, ${POPUP})`);
  const summary = await swEval(`__EGBackground.handle({type: "popup-state", tabUrl: "http://url-c.test:${port}/url-page", tabId: -1}, ${POPUP}).then((s) => s.learning)`);
  check("popup: learned decisions are counted as watching, acting, stopped and allowed",
    summary && summary.counts && summary.counts.active >= 2 && summary.counts.demoted >= 1 && summary.counts.undone >= 1 && summary.counts.shadow >= 1,
    JSON.stringify(summary && summary.counts));

  // ---- telemetry to the local learning store -----------------------------------------------------------------------
  // Every periodic pass (the week ticks above) already sent a native batch; read them all.
  const flushed = await swEval("__EGBackground.learning.flush()");
  await readNativePosts();
  if (opt("--learn-dump")) fs.writeFileSync(opt("--learn-dump"), learnPosts.map((p) => p.body.replace(/\n/g, " ")).join("\n") + "\n");
  const batches = learnPosts.map((p) => JSON.parse(p.body));
  const observations = batches.flatMap((b) => b.observations), feedbackEvents = batches.flatMap((b) => b.feedback);
  const signals = feedbackEvents.map((f) => `${f.signal}:${f.host}`);
  const row = observations.find((o) => o.host === "learnme-tracker.test" && o.actor === "site-a.test");
  check("telemetry: batches use the local native bridge in the store contract, each under 256 KB",
    learnPosts.length >= 1 && batches.every((b) => b.schema === 1 && Object.keys(b).join() === "schema,observations,feedback") &&
    learnPosts.every((p) => p.bytes <= 256 * 1024 && p.type === "application/json") &&
    row && row.layer === "browser" && row.count >= 1 && row.features.types && row.features.id_query >= 1 &&
    observations.every((o) => o.layer === "browser" && typeof o.actor === "string" && typeof o.host === "string" && Number.isInteger(o.count) && Number.isInteger(o.blocked)),
    JSON.stringify({flushed, posts: learnPosts.length, row}).slice(0, 400));
  const allowed = new Set(["allow", "undo", "pause", "relax", "exception", "user_block", "retry_storm", "reload_after_block", "blocked_still_working"]);
  check("telemetry: feedback carries the reload, pause and undo signals, all store signals",
    signals.includes("reload_after_block:learnme-tracker.test") && signals.includes("undo:learnme-tracker.test") && signals.some((x) => x.startsWith("pause:learned-url.test")) &&
    feedbackEvents.every((f) => allowed.has(f.signal)), signals.join(" "));
  const blockedRow = observations.find((o) => o.host === "learnme-tracker.test" && o.blocked >= 1 && o.features.blocked_by);
  const decided = observations.find((o) => o.features.learned && Object.keys(o.features.learned).some((k) => /_T[12]$/.test(k)));
  check("telemetry: blocks are counted by category, decisions by tier", Boolean(blockedRow && decided),
    String(JSON.stringify({blocked: blockedRow && blockedRow.features.blocked_by, learned: decided && decided.features.learned})).slice(0, 300));
  await swEval("__nativeAccept = false");
  await visit(`http://site-a.test:${port}/learn-page?late=1`, 300);
  const refused = await swEval("__EGBackground.learning.flush()");
  await swEval("__nativeAccept = true; __nativePosts.length = 0");
  learnPosts.length = 0;
  const next = await swEval("__EGBackground.learning.flush()");
  await readNativePosts();
  // Only the companion's own snapshot row may go out next; the refused rows never come back.
  const resent = learnPosts.flatMap((p) => JSON.parse(p.body).observations).filter((o) => o.host !== "companion.invalid");
  check("telemetry: a batch the guard does not take is dropped, never queued", refused.sent === 0 && resent.length === 0, JSON.stringify({refused, next, resent}).slice(0, 300));
  // A proxy that is not the local guard (a company's, say) answers the reserved name too: it must receive nothing.
  healthGuard = "egress-guard"; // the impostor supplies precisely the old trusted marker
  await swEval("__nativeAvailable = false; __nativePosts.length = 0");
  learnPosts.length = 0;
  await visit(`http://site-a.test:${port}/learn-page?other=1`, 300);
  const foreign = await swEval("__EGBackground.learning.flush()");
  await readNativePosts();
  await swEval("__nativeAvailable = true");
  check("telemetry: an HTTP proxy claiming to be Egress Guard receives no aggregates when the native host is absent",
    foreign.sent === 0 && learnPosts.length === 0 && networkLearnPosts.length === 0, JSON.stringify({foreign, native: learnPosts.length, network: networkLearnPosts.length}));


  // ---- cookie consent: reject, read back, never accept by script ---------------------------------------------------
  await navigate(page, `http://consent.test:${port}/consent-accepted`);
  const cookieNow = () => evaluate(page, "document.cookie").catch(() => "");
  check("consent: a stored OneTrust acceptance is rewritten to necessary-only",
    await waitFor(async () => /groups=C0001%3A1%2CC0002%3A0%2CC0004%3A0/.test(await cookieNow()), 15000), await cookieNow());
  await navigate(page, `http://consent.test:${port}/consent-banner`);
  const choice = () => evaluate(page, "window.__choice || 'none'").catch(() => "none");
  check("consent: a cookie banner is answered with Reject, never Accept", await waitFor(async () => (await choice()) === "reject", 15000), await choice());
  await navigate(page, `http://consent.test:${port}/consent-scripted-accept`);
  await sleep(2000);
  check("consent: a scripted Accept click inside a cookie prompt is cancelled", (await evaluate(page, "window.__accepted || 0")) === 0);
  await click(page, "#accept");
  await sleep(300);
  check("consent: the user's own Accept click still goes through", (await evaluate(page, "window.__accepted || 0")) === 1);
  const consentState = await swEval(`chrome.storage.session.get(null).then((all) => Object.entries(all).filter(([k]) => k.startsWith("consent:")).map(([, v]) => v))`);
  check("consent: the popup's per-tab record names what happened", Array.isArray(consentState) && consentState.some((s) => s.vetoes >= 1), JSON.stringify(consentState).slice(0, 300));
  // The automation (~15 ms of script per frame) runs only where a prompt is likely: here, yes; on a plain page, never.
  const hasAutomation = () => swEval(`chrome.tabs.query({}).then((tabs) => Promise.all(tabs.filter((t) => /^https?:/.test(t.url || "")).map((t) =>
    chrome.scripting.executeScript({target: {tabId: t.id}, func: () => [location.pathname, Boolean(globalThis.__egConsentRun)]}).then((r) => r[0].result, () => null))))`);
  await navigate(page, `http://consent.test:${port}/consent-banner`);
  await waitFor(async () => (await hasAutomation()).some((r) => r && r[0] === "/consent-banner" && r[1]), 8000);
  const onBanner = await hasAutomation();
  await navigate(page, `http://site-a.test:${port}/name-read`);
  await sleep(1500);
  const onPlain = await hasAutomation();
  check("consent: the automation runs on a page with a cookie banner and not on a plain page",
    onBanner.some((r) => r && r[0] === "/consent-banner" && r[1]) && onPlain.some((r) => r && r[0] === "/name-read" && !r[1]), JSON.stringify({onBanner, onPlain}));

  }
  if (!protectionOnly) {
  // ---- email click trackers: decodable ones skip the tracker, opaque ones stop -------------------------------------
  hits.length = 0;
  const bodyText = () => evaluate(page, "document.body ? document.body.innerText : ''").catch(() => "");
  const here = () => evaluate(page, "location.href").catch(() => "");
  const ses = `http://r1.us-east-2.awstrack.me/L0/${encodeURIComponent(`http://publisher.example:${port}/article?id=9`)}/1/010f0193aabbccdd-11223344-5566-7788-99aa-bbccddeeff00-000000/AbC=401`;
  await cdp("Page.navigate", {url: ses}, page);
  check("email: an Amazon SES link opens its destination without touching the tracker",
    await waitFor(async () => (await here()).endsWith("/article?id=9"), 15000) && !hits.some((h) => h.host.endsWith("awstrack.me")), `${await here()} ${hitPaths().join(" ")}`);
  const payload = Buffer.from(JSON.stringify({e: `http://publisher.example:${port}/article?id=11`, p: 1, s: 2, sub: "link-redirect"})).toString("base64url");
  await cdp("Page.navigate", {url: `http://news.substack.com/redirect/2/${payload}.sig`}, page);
  check("email: a Substack link opens its destination without touching Substack",
    await waitFor(async () => (await here()).endsWith("/article?id=11"), 15000) && !hits.some((h) => h.host === "news.substack.com"), await here());
  await cdp("Page.navigate", {url: "http://links.mail.test/ls/click?upn=u001.AbCdEfGh"}, page);
  check("email: an opaque SendGrid link stops on a page that says the click would be reported",
    await waitFor(async () => /tells SendGrid you clicked/.test(await bodyText()), 15000), (await bodyText()).split("\n").slice(0, 4).join(" | "));
  check("email: the opaque tracker received nothing", !hits.some((h) => h.host === "links.mail.test"));
  // Compact DNR candidate patterns must work in Chrome's real regex budget;
  // strict runtime recognition keeps genuine long-token tracking links stopped.
  const shortCandidate = "http://click.mail.test/?qs=ab12&signature=keep%2Bdata";
  const functionalControl = "http://functional.mail.test/cookie-control";
  const controlSeed = await cdp("Network.setCookie", {name: "eg_eval_seed", value: "synthetic", url: functionalControl}, page);
  await cdp("Page.navigate", {url: functionalControl}, page);
  const cookieControl = await waitFor(async () => (await here()) === functionalControl && hits.some(hit => hit.host === "functional.mail.test" && hit.cookie?.includes("eg_eval_seed=synthetic")), 10000);
  const controlCookies = await cdp("Network.getCookies", {urls: [functionalControl]}, page);
  check("email: ordinary functional origin can send and set the synthetic cookie", controlSeed.success && cookieControl && controlCookies.cookies.some(cookie => cookie.name === "eg_eval_set"));
  const bounceSeed = await cdp("Network.setCookie", {name: "eg_eval_seed", value: "synthetic", url: shortCandidate}, page);
  await cdp("Page.navigate", {url: shortCandidate}, page);
  check("email: a short functional lookalike opens unchanged, once, with GPC intact",
    await waitFor(async () => (await here()) === shortCandidate && hits.some(h => h.host === "click.mail.test" && h.query === "?qs=ab12&signature=keep%2Bdata" && h.gpc === "1"), 15000), await here());
  const bounceCookies = await cdp("Network.getCookies", {urls: [shortCandidate]}, page);
  check("email: exact false-candidate continuation preserves bounce Cookie and Set-Cookie stripping", bounceSeed.success &&
    hits.some(hit => hit.host === "click.mail.test" && hit.query === "?qs=ab12&signature=keep%2Bdata" && hit.cookie === null) &&
    bounceCookies.cookies.some(cookie => cookie.name === "eg_eval_seed") && !bounceCookies.cookies.some(cookie => cookie.name === "eg_eval_set"),
    JSON.stringify({seeded: bounceSeed.success, received: hits.filter(hit => hit.host === "click.mail.test"), stored: bounceCookies.cookies.map(cookie => cookie.name)}));
  // A built-in redirector (no packaged name) keeps the same stripping.
  const builtInCandidate = "http://click.sendgrid.net/?qs=ab12";
  const builtInSeed = await cdp("Network.setCookie", {name: "eg_eval_seed", value: "synthetic", url: builtInCandidate}, page);
  await cdp("Page.navigate", {url: builtInCandidate}, page);
  const navigated = () => hits.filter(h => h.host === "click.sendgrid.net" && h.query === "?qs=ab12");   // the navigation, not the favicon
  const builtInOpened = await waitFor(async () => (await here()) === builtInCandidate && navigated().length > 0, 15000);
  const builtInCookies = await cdp("Network.getCookies", {urls: [builtInCandidate]}, page);
  check("email: a false candidate on a built-in redirector opens without Cookie or Set-Cookie", builtInSeed.success && builtInOpened &&
    navigated().every(hit => hit.cookie === null) && !builtInCookies.cookies.some(cookie => cookie.name === "eg_eval_set"),
    JSON.stringify({opened: builtInOpened, received: navigated(), stored: builtInCookies.cookies.map(cookie => cookie.name)}));
  await cdp("Page.navigate", {url: shortCandidate}, page);
  await waitFor(async () => (await here()) === shortCandidate, 15000);
  const referrerProbe = await evaluate(page, "new Promise(resolve=>{const image=new Image();image.onload=image.onerror=()=>resolve(true);image.src='http://functional.mail.test/referrer-check';setTimeout(()=>resolve(false),5000)})");
  const referrerHit = hits.find(hit => hit.host === "functional.mail.test" && hit.path === "/referrer-check");
  check("email: explicit false-candidate continuation retains an origin-only referrer", referrerProbe && referrerHit?.referer === "http://click.mail.test/", JSON.stringify(referrerHit || null));
  // Bounce tracking: a redirector a page sends you through loses the id it set; one you navigate to yourself keeps it.
  const bounceUrl = "http://go.bounce.test/b?u=" + encodeURIComponent("http://functional.mail.test/cookie-control");
  const bounceJar = async () => (await cdp("Network.getCookies", {urls: ["http://go.bounce.test/"]}, page)).cookies.filter((c) => c.name === "eg_bt").length;
  await evaluate(page, `location.href = ${JSON.stringify(bounceUrl)}`).catch(() => {});
  const bounced = await waitFor(async () => (await here()) === "http://functional.mail.test/cookie-control" && (await bounceJar()) === 0, 10000);
  await cdp("Page.navigate", {url: bounceUrl}, page);
  const typedKept = await waitFor(async () => (await here()) === "http://functional.mail.test/cookie-control" && (await bounceJar()) === 1, 10000);
  check("bounce: a redirector a page sends you through loses the cookie it set; one you open yourself keeps it", bounced && typedKept,
    JSON.stringify({bounced, typedKept, jar: await bounceJar()}));
  // window.name does not carry an id to another site; within a site it stays (page-hygiene.js).
  const nameAfter = async (to) => {
    await cdp("Page.navigate", {url: `http://site-a.test:${port}/name-set?to=${encodeURIComponent(to)}`}, page);
    await waitFor(async () => /^name:/.test(await evaluate(page, "document.title").catch(() => "")), 10000);
    return evaluate(page, "document.title").catch(() => "");
  };
  const crossName = await nameAfter(`http://site-b.test:${port}/name-read`), sameName = await nameAfter(`http://site-a.test:${port}/name-read`);
  check("window.name: an id set on one site is gone on the next site, and kept within a site", crossName === "name:" && sameName === "name:eg-id-42",
    JSON.stringify({crossName, sameName}));
  // A page's own unsafe-url meta referrer is rewritten to Chrome's default.
  hits.length = 0;
  await cdp("Page.navigate", {url: `http://site-a.test:${port}/meta-referrer?topic=private-health-42`}, page);
  await waitFor(async () => hits.some((h) => h.host === "functional.mail.test" && h.query === "?meta=2"), 10000);
  const metaHit = (n) => hits.find((h) => h.host === "functional.mail.test" && h.query === `?meta=${n}`) || null;
  const metaContent = await evaluate(page, `document.querySelector('meta[name="referrer"]').content`).catch(() => "");
  check("meta referrer: static and subsequent cross-site requests carry no referrer even with unsafe-url meta",
    metaContent === "strict-origin-when-cross-origin" && metaHit(1)?.referer === null && metaHit(2)?.referer === null,
    JSON.stringify({early: metaHit(1), later: metaHit(2), metaContent}));
  hits.length = 0;
  await cdp("Page.navigate", {url: "http://click.mail.test/?qs=" + "a".repeat(80)}, page);
  check("email: the next real SFMC tracker on the same host is stopped before the request",
    await waitFor(async () => /tells Salesforce Marketing Cloud you clicked/.test(await bodyText()), 15000) && !hits.some(h => h.host === "click.mail.test"));
  await cdp("Page.navigate", {url: "http://spark.mail.test/f/a/" + "a".repeat(22) + "~~/xyz~/" + "b".repeat(40)}, page);
  check("email: SparkPost's long-token link is stopped before the request",
    await waitFor(async () => /tells SparkPost you clicked/.test(await bodyText()), 15000) && !hits.some(h => h.host === "spark.mail.test"));
  learnPosts.length = 0;
  await swEval("__EGBackground.learning.flush()");
  await readNativePosts();
  const emailRows = learnPosts.flatMap((p) => JSON.parse(p.body).observations);
  const emailOut = (outcome) => emailRows.some((o) => o.features.email && o.features.email[outcome] >= 1);
  const snapshotRow = emailRows.find((o) => o.host === "companion.invalid");
  check("telemetry: email links opened directly and stopped are reported, with the companion's decision snapshot",
    emailOut("direct") && emailOut("stopped") && snapshotRow && Number.isInteger(snapshotRow.features.decisions_active_max),
    JSON.stringify(emailRows.map((o) => [o.host, o.features.email || o.features.decisions_active_max])).slice(0, 300));

  // This week (core/weekly.js): what the popup's Learning tab counts, from the consent and email runs above.
  const weekOf = () => swEval(`chrome.storage.local.get("egressGuardWeek").then((r) => EGWeekly.totals(EGWeekly.clean(r.egressGuardWeek)))`);
  let week = null;
  await waitFor(async () => { week = await weekOf(); return Boolean(week && week.email_stopped >= 3); }, 5000);
  check("this week: rejected prompts and skipped or stopped email trackers are counted; confirmations never exceed rejections",
    Boolean(week) && week.consent_rejected >= 1 && week.consent_confirmed <= week.consent_rejected && week.email_direct >= 2 && week.email_stopped >= 3, JSON.stringify(week));

  if (shots) {
    // The Learning tab, as the popup shows it after the learning, consent and email checks (360 px wide, light and dark).
    const pop = (await cdp("Target.attachToTarget", {targetId: (await cdp("Target.createTarget", {url: "about:blank"})).targetId, flatten: true})).sessionId;
    await cdp("Page.enable", {}, pop);
    for (const scheme of ["light", "dark"]) {
      await cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]}, pop);
      await cdp("Emulation.setDeviceMetricsOverride", {width: 360, height: 600, deviceScaleFactor: 2, mobile: false}, pop);
      await navigate(pop, `chrome-extension://${id}/popup.html`);
      await evaluate(pop, "document.getElementById('row-settings').click(); document.getElementById('row-hood').click()");
      await until(pop, "!document.getElementById('learning-group').hidden && !document.getElementById('week-group').hidden", "popup learning tab rendered");
      await sleep(300);
      const {data} = await cdp("Page.captureScreenshot", {format: "png"}, pop);
      fs.writeFileSync(path.join(shots, `learning-${scheme}.png`), Buffer.from(data, "base64"));
      console.log(`screenshot ${path.join(shots, `learning-${scheme}.png`)}`);
    }
    await cdp("Target.closeTarget", {targetId: (await cdp("Target.getTargets")).targetInfos.find((t) => t.url.includes("popup.html")).targetId});
  }

  // Fingerprinting: a web page cannot read the warning page at the fixed id (use_dynamic_url).
  await navigate(page, PAGE);
  const probe = await evaluate(page, `fetch("chrome-extension://${id}/warning.html").then(() => "readable", () => "refused")`);
  check("fingerprint: a site cannot fetch warning.html at the fixed extension id", probe === "refused", probe);
  }

  // The state transport is mocked above, but Chrome's DNR, badge, storage and
  // popup are real. Advance only the worker clock to avoid a one-minute wait.
  if (!argv.includes("--email-only")) {
    if (protectionOnly) await navigate(page, PAGE);
    const protectionTabId = await swEval('chrome.tabs.query({url: "http://publisher.example/*"}).then(tabs => tabs[0].id)');
    const setProtection = (state, offset) => swEval(`(async () => {
      __nativeProtection = ${JSON.stringify(state)}; Date.now = () => __nativeRealNow()+${offset};
      return __EGBackground.protection.poll();
    })()`);
    const degraded = await setProtection("FAIL_OPEN", 61000);
    const sets = await swEval("chrome.declarativeNetRequest.getEnabledRulesets()");
    const badge = await swEval("chrome.action.getBadgeText({})");
    check("Mac protection degraded: Chrome enables the emergency set and red badge", degraded.state === "FAIL_OPEN" && degraded.emergency === true && degraded.badgeRed === true && sets.includes("emergency") && badge === "!");
    const targetId = (await cdp("Target.createTarget", {url: "about:blank"})).targetId;
    const pop = (await cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
    await cdp("Page.enable", {}, pop);
    await cdp("Emulation.setDeviceMetricsOverride", {width: 390, height: 600, deviceScaleFactor: 1, mobile: false}, pop);
    await navigate(pop, `chrome-extension://${id}/popup.html?tab=${protectionTabId}`);
    await until(pop, "!document.getElementById('mac-protection').hidden && !document.getElementById('mac-protection-continue').disabled", "degraded status received");
    if (protectionShots) {
      fs.mkdirSync(protectionShots, {recursive: true});
      for (const width of [390, 1440]) await screenshot(pop, path.join(protectionShots, `mac-degraded-${width}.png`), width);
    }
    await cdp("Emulation.setDeviceMetricsOverride", {width: 390, height: 600, deviceScaleFactor: 1, mobile: false}, pop);
    await click(pop, "#mac-protection-continue");
    await until(pop, "document.getElementById('mac-protection-continue').hidden", "degraded continuation acknowledged");
    check("Mac protection: Continue degraded leaves the targeted fallback on", (await swEval("chrome.declarativeNetRequest.getEnabledRulesets()")).includes("emergency"));
    await swEval("__nativeAvailable = false");
    const missing = await setProtection("UNKNOWN", 122000);
    check("Mac protection after valid reading: missing witness keeps emergency and red badge",
      missing.state === "UNKNOWN" && Number.isFinite(missing.witnessSeenAt) && missing.emergency === true &&
      missing.badgeRed === true && (await swEval("chrome.declarativeNetRequest.getEnabledRulesets()")).includes("emergency") &&
      (await swEval("chrome.action.getBadgeText({})")) === "!");
    await swEval("__nativeAvailable = true");
    const recovered = await setProtection("FULL", 0);
    await swEval("Date.now = __nativeRealNow");
    await until(pop, "document.getElementById('mac-protection').hidden", "Mac protection restored");
    check("Mac protection restored: emergency rules and red badge clear", recovered.state === "FULL" && recovered.emergency === false && recovered.badgeRed === false && !(await swEval("chrome.declarativeNetRequest.getEnabledRulesets()")).includes("emergency"));
    if (protectionShots) for (const width of [390, 1440]) await screenshot(pop, path.join(protectionShots, `mac-full-${width}.png`), width);
    await cdp("Target.closeTarget", {targetId});
  }

  const external = hits.filter((h) => !FIXTURE_HOSTS.includes(h.host) && !PORT_FIXTURES.includes(h.host) && !PORT_MAPPED.includes(h.host) && h.host !== "127.0.0.1");
  check("no unexpected hosts reached the fixture server", external.length === 0, JSON.stringify(external));
} catch (error) {
  check("harness", false, error.stack || String(error));
} finally {
  try { await cdp("Browser.close"); } catch {}
  await sleep(500);
  try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
  server.close();
  fs.rmSync(work, {recursive: true, force: true});
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) console.log(stderr.split("\n").filter((l) => !/cv_display_link|allocator multiple/.test(l)).slice(0, 25).join("\n"));
  process.exit(failed.length ? 1 : 0);
}
