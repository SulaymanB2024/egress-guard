// Receiver-side GPC qualification for an isolated, local fixture. No browser
// profile, actual page visit, or identifier is read from the user's session.
// https://www.w3.org/TR/2026/WD-gpc-20260924/#global-privacy-control-property
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath, pathToFileURL} from "node:url";
import {DEFAULT_CHROME, launch, removeProfile, stockProfile, waitFor} from "../../tests/browser/cdp.mjs";
import {setUpCompanion} from "../lib/browser.mjs";
import {buildCompanion} from "../lib/companion.mjs";
import {startServer, html, js, send} from "../lib/server.mjs";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const CACHE = path.join(REPO, ".cache", "lab");
const PAGE = "https://gpc-page.test";
const FRAME = "https://gpc-frame.test";
export const REALMS = ["document", "same-frame", "cross-frame", "dedicated-worker", "shared-worker", "service-worker"];

// Only the requested opt-out signal is retained. Values from other headers,
// user agents, device APIs, cookies and URLs are never collected.
export function classifyHeader(rawHeaders) {
  const values = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i].toLowerCase() === "sec-gpc") values.push(rawHeaders[i + 1]);
  }
  if (values.length === 0) return "omitted";
  if (values.length === 1 && values[0] === "1") return "opt-out";
  return "invalid";
}

function readSignal() {
  try {
    const value = navigator.globalPrivacyControl;
    if (typeof value === "boolean") return value ? "true" : "false";
    return "unavailable";
  } catch {
    return "unavailable";
  }
}

async function observe(realm) {
  const signal = readSignal();
  // A harmless local GET with a fixed case label. The receiver, not fetch's
  // return value, determines whether and what signal was received.
  try { await fetch(`/future/signal/${realm}`, {cache: "no-store"}); } catch {}
  return {realm, signal};
}

function bounded(task) {
  let timer;
  return Promise.race([
    Promise.resolve().then(task).catch(() => ({signal: "no-reply"})),
    new Promise(resolve => { timer = setTimeout(() => resolve({signal: "no-reply"}), 7000); })
  ]).finally(() => clearTimeout(timer));
}

async function frameSignal(realm, origin) {
  const frame = document.createElement("iframe");
  frame.src = `${origin}/future/frame/${realm}`;
  let receive;
  try {
    return await bounded(() => new Promise(resolve => {
      receive = event => {
        if (event.source === frame.contentWindow && event.origin === origin && event.data?.realm === realm) {
          resolve(event.data);
        }
      };
      addEventListener("message", receive);
      document.body.append(frame);
    }));
  } finally {
    if (receive) removeEventListener("message", receive);
    frame.remove();
  }
}

async function dedicatedSignal() {
  if (typeof Worker !== "function") return {signal: "unavailable-realm"};
  let worker;
  try {
    return await bounded(() => new Promise(resolve => {
      worker = new Worker("/future/worker/dedicated-worker.js");
      worker.onmessage = event => resolve(event.data);
      worker.onerror = () => resolve({signal: "no-reply"});
    }));
  } finally {
    worker?.terminate();
  }
}

async function sharedSignal() {
  if (typeof SharedWorker !== "function") return {signal: "unavailable-realm"};
  let worker;
  try {
    return await bounded(() => new Promise(resolve => {
      worker = new SharedWorker("/future/worker/shared-worker.js");
      worker.port.onmessage = event => resolve(event.data);
      worker.onerror = () => resolve({signal: "no-reply"});
      worker.port.start();
    }));
  } finally {
    worker?.port.close();
  }
}

async function serviceSignal() {
  if (!navigator.serviceWorker) return {signal: "unavailable-realm"};
  let registration;
  const channel = new MessageChannel();
  try {
    return await bounded(async () => {
      registration = await navigator.serviceWorker.register("/future/worker/service-worker.js", {scope: "/future/"});
      const ready = await navigator.serviceWorker.ready;
      return new Promise(resolve => {
        channel.port1.onmessage = event => resolve(event.data);
        ready.active.postMessage(null, [channel.port2]);
      });
    });
  } finally {
    channel.port1.close();
    if (registration) await registration.unregister().catch(() => {});
  }
}

const OBSERVER = [readSignal, observe].map(String).join("\n");

function fixturePage() {
  const helpers = [bounded, frameSignal, dedicatedSignal, sharedSignal, serviceSignal].map(String).join("\n");
  return `<!doctype html><title>Local privacy signal qualification</title><body><script>
${OBSERVER}
${helpers}
Promise.all([
  bounded(() => observe("document")),
  frameSignal("same-frame", ${JSON.stringify(PAGE)}),
  frameSignal("cross-frame", ${JSON.stringify(FRAME)}),
  dedicatedSignal(), sharedSignal(), serviceSignal()
]).then(results => { window.__gpcAudit = results; });
</script></body>`;
}

const WORKERS = {
  "dedicated-worker": `observe("dedicated-worker").then(value => postMessage(value));`,
  "shared-worker": `onconnect = event => { observe("shared-worker").then(value => event.ports[0].postMessage(value)); };`,
  "service-worker": `addEventListener("install", event => event.waitUntil(skipWaiting()));
addEventListener("activate", event => event.waitUntil(clients.claim()));
addEventListener("message", event => event.waitUntil(observe("service-worker").then(value => event.ports[0].postMessage(value))));`
};

function record(map, key, req) {
  const rows = map.get(key) || [];
  rows.push(classifyHeader(req.rawHeaders));
  map.set(key, rows);
}

function fixture(received) {
  return (req, res, url) => {
    if (![PAGE, FRAME].includes(url.origin) || req.method !== "GET") return send(res, 404, "text/plain");
    if (url.origin === PAGE && url.pathname === "/future/index.html") {
      record(received, "entry/document", req);
      return html(res, fixturePage());
    }
    if (url.pathname.startsWith("/future/frame/")) {
      const realm = url.pathname.split("/").at(-1);
      if ((realm === "same-frame" && url.origin === PAGE) || (realm === "cross-frame" && url.origin === FRAME)) {
        record(received, `entry/${realm}`, req);
        return html(res, `<!doctype html><script>${OBSERVER}\nobserve(${JSON.stringify(realm)}).then(value => parent.postMessage(value, ${JSON.stringify(PAGE)}));</script>`);
      }
    }
    if (url.origin === PAGE && url.pathname.startsWith("/future/worker/")) {
      const realm = path.basename(url.pathname, ".js");
      if (Object.hasOwn(WORKERS, realm)) {
        record(received, `entry/${realm}`, req);
        return js(res, `${OBSERVER}\n${WORKERS[realm]}`, {"Service-Worker-Allowed": "/future/"});
      }
    }
    if (url.pathname.startsWith("/future/signal/")) {
      const realm = url.pathname.split("/").at(-1);
      if (REALMS.includes(realm) && (realm === "cross-frame" ? url.origin === FRAME : url.origin === PAGE)) {
        record(received, `fetch/${realm}`, req);
        return send(res, 204, "text/plain");
      }
    }
    return send(res, 404, "text/plain");
  };
}

export function summarizeHeaders(values = []) {
  if (!values.length) return "not-received";
  if (values.every(value => value === values[0])) return values[0];
  return "mixed";
}

export function summarizeRows(results, received) {
  return REALMS.map((realm, index) => {
    const result = results?.[index];
    const signal = result?.realm === realm && ["true", "false", "unavailable"].includes(result.signal) ? result.signal
      : result?.signal === "unavailable-realm" ? "unavailable-realm" : "no-reply";
    return {
      realm,
      navigator: signal,
      entry: summarizeHeaders(received.get(`entry/${realm}`)),
      fetch: summarizeHeaders(received.get(`fetch/${realm}`))
    };
  });
}

// This uses the native Chromium browser-test setting in a new scratch profile
// only. The official rollout is region- and feature-gated. This optional arm
// previews the implementation; it does not attest availability in a user profile.
function nativePreview(profile) {
  const file = path.join(profile, "Default", "Preferences");
  const preferences = JSON.parse(fs.readFileSync(file, "utf8"));
  preferences.universal_optout = {enabled: true};
  fs.writeFileSync(file, JSON.stringify(preferences));
  return ["--enable-features=UniversalOptOut,UniversalOptOutSettings,GlobalPrivacyControlApi"];
}

async function runArm({chrome, name, level, extension, preview, server, received, scratch}) {
  received.clear();
  const profile = fs.mkdtempSync(path.join(scratch, `${name}-`));
  let browser;
  try {
    stockProfile(profile);
    const args = ["--no-proxy-server", `--ignore-certificate-errors-spki-list=${server.spki}`,
      `--host-resolver-rules=MAP gpc-page.test 127.0.0.1:${server.port}, MAP gpc-frame.test 127.0.0.1:${server.port}, MAP * ~NOTFOUND`];
    if (preview) args.push(...nativePreview(profile));
    browser = launch({bin: chrome, profile, args, timeout: 30000});
    const {cdp, evaluate} = browser;
    const version = (await cdp("Browser.getVersion")).product;
    if (level) await setUpCompanion(browser, extension, level, []);
    const {targetId} = await cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    await cdp("Page.enable", {}, sessionId);
    await cdp("Page.navigate", {url: `${PAGE}/future/index.html`}, sessionId);
    const ready = await waitFor(() => evaluate(sessionId, "Array.isArray(window.__gpcAudit)"), 20000);
    const results = ready ? await evaluate(sessionId, "window.__gpcAudit") : null;
    return {name, version, complete: Boolean(ready), rows: summarizeRows(results, received)};
  } finally {
    try { if (browser) await browser.close(); } finally { await removeProfile(profile); }
  }
}

async function main(argv) {
  let chrome = DEFAULT_CHROME, extension = null, chromeOnly = false, preview = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--chrome" && argv[i + 1]) chrome = argv[++i];
    else if (argv[i] === "--extension" && argv[i + 1]) extension = path.resolve(argv[++i]);
    else if (argv[i] === "--chrome-only") chromeOnly = true;
    else if (argv[i] === "--native-preview") preview = true;
    else throw new Error(`unknown or incomplete option: ${argv[i]}`);
  }
  fs.mkdirSync(CACHE, {recursive: true});
  if (!chromeOnly && !extension) extension = buildCompanion({repo: REPO, cacheDir: CACHE, log: console.log}).chrome;
  const scratch = fs.mkdtempSync(path.join(CACHE, "gpc-realms-"));
  const received = new Map();
  const server = await startServer({certDir: path.join(scratch, "cert"), handle: fixture(received)});
  const configs = [{name: "chrome"}];
  if (!chromeOnly) configs.push({name: "standard", level: "standard"}, {name: "strict", level: "strict"});
  if (preview) configs.push({name: "native-preview", preview: true});
  try {
    for (const config of configs) {
      const report = await runArm({chrome, extension, server, received, scratch, ...config});
      console.log(`${report.name} (${report.version})${report.complete ? "" : " — fixture incomplete"}`);
      console.table(report.rows);
      if (!report.complete) process.exitCode = 1;
    }
  } finally {
    await server.close();
    await removeProfile(scratch);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
}
