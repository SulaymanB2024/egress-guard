// A disposable headless Chrome pointed at the lab server, optionally with the Egress Guard companion at a given
// protection level. Callers see a few verbs: visit, load, restart, clearSiteData, close. Profiles are throwaway
// directories; the user's own Chrome profile is never touched.
import fs from "node:fs";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {createRequire} from "node:module";
import {launch, attachWorker, waitFor, sleep, stockProfile} from "../../tests/browser/support/cdp.mjs";
import {privacyBuild} from "./companion.mjs";
import {costInventory, DURATION_METRICS} from "./cost.mjs";

const require = createRequire(import.meta.url);
const Shield = require("../../browser/core/shield.js");
const {siteOf} = require("../../browser/core/hosts.js");

const PROTECTION = new Set(["standard", "strict", "relaxed", "noscript", "isolated"]);
const userAgents = new Map();

/** Headless Chrome says "HeadlessChrome" and sets navigator.webdriver; a person's Chrome does neither. */
function personLike(chrome) {
  if (!userAgents.has(chrome)) {
    const major = (execFileSync(chrome, ["--version"], {encoding: "utf8"}).match(/(\d+)\./) || [])[1] || "0";
    userAgents.set(chrome, `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`);
  }
  return [`--user-agent=${userAgents.get(chrome)}`, "--disable-blink-features=AutomationControlled"];
}

/**
 * Start the shield on a page session: a fresh seed, the plan applied to the page and, before they run, to every frame
 * and worker it starts. Returns {seed, beforeNavigate(url)}: call it before each top-level navigation, for the values
 * drawn for the site about to load.
 */
export async function shieldSession(browser, page) {
  const seed = crypto.randomBytes(16).toString("hex");
  const shielded = new Set([page]);
  const real = await browser.evaluate(page, `(async () => ({userAgent: navigator.userAgent, viewport: {width: innerWidth, height: innerHeight},
    uaData: navigator.userAgentData ? {...(await navigator.userAgentData.getHighEntropyValues(["architecture", "bitness", "fullVersionList", "platformVersion", "model"])),
      brands: navigator.userAgentData.brands, platform: navigator.userAgentData.platform} : {}}))()`);
  const plan = Shield.plan(real);
  for (const [method, params] of plan.page) await browser.cdp(method, params, page);
  // The top-level site now loading: its frames and workers get the values drawn for it, so none disagrees with its page.
  let site = null;
  browser.on("Target.attachedToTarget", async (p, parent) => {
    if (!shielded.has(parent)) return;
    shielded.add(p.sessionId);
    const frame = p.targetInfo.type === "iframe";
    const perSite = site ? Shield.forFrames(site, seed) : [];
    for (const [method, params] of [...(frame ? plan.page : plan.worker), ...perSite]) await browser.cdp(method, params, p.sessionId).catch(() => {});
    if (frame) await browser.cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, p.sessionId).catch(() => {});
    await browser.cdp("Runtime.runIfWaitingForDebugger", {}, p.sessionId).catch(() => {});
  });
  await browser.cdp("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: true, flatten: true}, page);
  async function beforeNavigate(url) {
    let origin, host;
    try { ({origin, hostname: host} = new URL(url)); } catch { return; }
    if (!/^https?:/.test(origin)) return;
    site = siteOf(host) || host;
    for (const [method, params] of Shield.forOrigin(origin, site, seed)) await browser.cdp(method, params).catch(() => {});
    for (const [method, params] of Shield.forSite(site, seed, real)) await browser.cdp(method, params, page).catch(() => {});
  }
  return {seed, beforeNavigate};
}

/**
 * Open Chrome. `level` is null for plain Chrome, or a protection level for the companion in `extension`.
 * `sites` are the publisher sites a per-site level is applied to. `blockedHosts` simulates a DNS filter.
 */
export async function openBrowser({chrome, profile, port, spki, extension = null, level = null, sites = [], blockedHosts = [], shield = false, blend = false, measureCost = false}) {
  if (level && !PROTECTION.has(level)) throw new Error(`unknown protection level ${level}`);
  if (level && !extension) throw new Error("a protection level needs the companion build");
  fs.mkdirSync(profile, {recursive: true});
  stockProfile(profile);
  const rules = [...blockedHosts.map((host) => `MAP ${host} ~NOTFOUND`), `MAP * 127.0.0.1:${port}`].join(", ");
  const args = [`--host-resolver-rules=${rules}`, `--ignore-certificate-errors-spki-list=${spki}`, "--no-proxy-server",
    "--disable-quic", "--window-size=1440,900", "--lang=en-US", ...personLike(chrome)];
  if (measureCost) args.push("--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows", "--disable-features=BackForwardCache");
  let browser, page, targetId, companion;
  let costReady = false;
  const loadEvents = new Set();
  const network = {sent: 0, blocked: 0, failed: 0}, tracing = {events: null, done: null};
  // The page's requests still in flight: the tracker may only hear a keepalive fetch or a beacon after the page is done.
  const inflight = new Set();
  // The shield's session: a fresh seed each time Chrome starts.
  let shielding = null;

  async function start() {
    browser = launch({bin: chrome, profile, args, timeout: measureCost ? 90000 : 30000});
    await browser.cdp("Browser.getVersion");
    companion = extension ? await setUpCompanion(browser, extension, level, sites, {blend}) : null;
    ({targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"}));
    page = (await browser.cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
    if (measureCost) await browser.cdp("Target.activateTarget", {targetId});
    await browser.cdp("Page.enable", {}, page);
    await browser.cdp("Network.enable", {}, page);
    browser.on("Network.requestWillBeSent", (params, session) => {
      if (session !== page) return;
      network.sent++;
      if (!/^(data|blob):/.test(params.request?.url || "")) inflight.add(params.requestId);
    });
    // A response means the server has handled the request; a body the page never reads (a fire-and-forget fetch) may
    // never report loadingFinished.
    for (const event of ["Network.responseReceived", "Network.loadingFinished"]) browser.on(event, (params, session) => { if (session === page) inflight.delete(params.requestId); });
    browser.on("Network.loadingFailed", (params, session) => {
      if (session !== page) return;
      inflight.delete(params.requestId);
      if (/BLOCKED_BY_CLIENT|NAME_NOT_RESOLVED/.test(params.errorText || "")) network.blocked++; else network.failed++;
    });
    browser.on("Tracing.dataCollected", (params) => { if (tracing.events) tracing.events.push(...params.value); });
    browser.on("Tracing.tracingComplete", () => tracing.done?.());
    browser.on("Page.lifecycleEvent", (p, session) => { if (session === page && p.name === "load") loadEvents.add(p.loaderId); });
    costReady = false;
    if (shield) shielding = await shieldSession(browser, page);
  }

  try { await start(); } catch (error) { await browser?.close().catch(() => {}); throw error; }


  /** Wait until every request the page sent has finished or failed (at most `limit` ms): its tracker has heard it by then. */
  async function settled(limit = 5000) {
    const end = Date.now() + limit;
    while (inflight.size && Date.now() < end) await sleep(20);
    return inflight.size === 0;
  }

  /**
   * Navigate and wait for the lab page's `window.__labDone` promise, then for the page's requests to settle; returns
   * the promise's value. Redirect chains are followed until `until(href)` accepts the address. A navigation that is
   * blocked or stalls returns {blocked: true, href} instead of throwing.
   */
  async function visit(url, {until = () => true, timeout = 20000} = {}) {
    inflight.clear();
    if (shielding) await shielding.beforeNavigate(url);
    await browser.cdp("Page.navigate", {url}, page);
    const end = Date.now() + timeout;
    let lastHref = "", since = Date.now();
    while (Date.now() < end) {
      let state = null;
      try { state = await browser.evaluate(page, "({href: location.href, ready: typeof window.__labDone === 'object', complete: document.readyState === 'complete'})"); } catch {}
      if (state) {
        if (state.href !== lastHref) { lastHref = state.href; since = Date.now(); }
        if (state.ready && until(state.href)) {
          try {
            const done = await browser.evaluate(page, "Promise.race([window.__labDone, new Promise((r) => setTimeout(() => r({timeout: true}), 15000))])");
            await settled();
            return done;
          } catch {}
        }
        const stuck = state.complete && Date.now() - since > 2500 && !(state.ready && until(state.href));
        if (/^chrome-error:|^chrome-extension:/.test(state.href) && Date.now() - since > 400 || stuck) return {blocked: true, href: state.href};
      }
      await sleep(100);
    }
    return {blocked: true, timeout: true, href: lastHref};
  }

  async function restart() {
    await browser.close();
    await start();
  }

  /** "Clear cookies and other site data": cookies and storage of the given origins; the HTTP cache only on request. */
  async function clearSiteData(origins, {cache = false} = {}) {
    await browser.cdp("Network.clearBrowserCookies", {}, page);
    for (const origin of origins) {
      try { await browser.cdp("Storage.clearDataForOrigin", {origin, storageTypes: "local_storage,indexeddb,cache_storage,service_workers,file_systems,websql"}); } catch {}
    }
    if (cache) await browser.cdp("Network.clearBrowserCache", {}, page);
  }

  /** Load `url` `n` times; returns per-load {ms, sent, blocked, failed}. */
  /** One cold load (cache off): its load-event time from Navigation Timing, and the requests sent and blocked. */
  async function load(url) {
    Object.assign(network, {sent: 0, blocked: 0, failed: 0});
    await browser.cdp("Network.setCacheDisabled", {cacheDisabled: true}, page);
    try {
      const done = await visit(url);
      const ms = await browser.evaluate(page, "(performance.getEntriesByType('navigation')[0] || {}).loadEventEnd || null").catch(() => null);
      return {ms, ...network, ok: !done.blocked};
    } finally { await browser.cdp("Network.setCacheDisabled", {cacheDisabled: false}, page); }
  }

  async function loadCost(url, n) {
    const out = [];
    for (let i = 0; i < n; i++) out.push(await load(url));
    return out;
  }

  async function costNavigation(url) {
    loadEvents.clear(); inflight.clear();
    Object.assign(network, {sent: 0, blocked: 0, failed: 0});
    if (shielding) await shielding.beforeNavigate(url);
    const navigation = await browser.cdp("Page.navigate", {url}, page);
    if (navigation.errorText || !navigation.loaderId) throw new Error(`Cost navigation failed on ${url}: ${navigation.errorText || "no loader"}`);
    if (!await waitFor(() => loadEvents.has(navigation.loaderId), 60000, 25)) throw new Error(`Cost navigation did not load: ${url}`);
    // The lab resolves __labDone 400 ms after load, giving document-idle work a
    // bounded opportunity to run. Read the actual navigation, with no CDP polling.
    const done = await browser.evaluate(page, `(async () => ({loaded: (await window.__labDone)?.loaded === true,
      href: location.href, app: document.documentElement.dataset.app,
      ms: performance.getEntriesByType('navigation')[0]?.loadEventEnd}))()`);
    if (!done?.loaded || done.href !== url || done.app !== "ready" || !Number.isFinite(done.ms) || done.ms <= 0 || !await settled()) {
      throw new Error(`Incomplete cost page: ${url}`);
    }
    return done.ms;
  }

  /** A cold navigation with a fresh performance agent measuring CPU thread ticks. */
  async function costLoad(url, {work: measureWork = true} = {}) {
    await browser.cdp("Network.setCacheDisabled", {cacheDisabled: true}, page);
    let measurement;
    try {
      if (!costReady) {
        await browser.cdp("Page.setLifecycleEventsEnabled", {enabled: true}, page);
        costReady = true;
      }
      if (!measureWork) return {ms: await costNavigation(url), ...network, ok: true};
      // Chrome may recreate its renderer performance agent on a document change,
      // even within one site/process. A separate new CDP session per load starts
      // the cumulative counters at zero and follows the navigation's new agent.
      ({sessionId: measurement} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true}));
      const metrics = async () => Object.fromEntries((await browser.cdp("Performance.getMetrics", {}, measurement)).metrics.map((m) => [m.name, m.value]));
      await browser.cdp("Performance.enable", {timeDomain: "threadTicks"}, measurement);
      const ms = await costNavigation(url);
      const after = await metrics();
      const work = Object.fromEntries(DURATION_METRICS.map((name) => [name, after[name] * 1000]));
      if (!Number.isFinite(after.ThreadTime) || after.ThreadTime <= 0 || work.TaskDuration <= 0 || work.ScriptDuration <= 0 ||
        !Object.values(work).every((n) => Number.isFinite(n) && n >= 0)) throw new Error(`Missing CDP cost counters on ${url}`);
      // Heap is a gauge, not a cumulative duration. Compare retained heap after
      // identical GC in both arms; exclude this GC from the measured CPU window.
      await browser.cdp("HeapProfiler.collectGarbage", {}, measurement);
      work.JSHeapUsedSize = (await metrics()).JSHeapUsedSize;
      if (!Number.isFinite(work.JSHeapUsedSize) || work.JSHeapUsedSize < 0) throw new Error(`Missing CDP heap metric on ${url}`);
      return {ms, ...network, ok: true, metrics: work};
    } finally {
      if (measurement) await browser.cdp("Target.detachFromTarget", {sessionId: measurement});
      await browser.cdp("Network.setCacheDisabled", {cacheDisabled: false}, page);
    }
  }

  /** One uncached load under a browser trace: {ms, work}, where work is the page's main-thread time by kind (mainThreadWork). */
  async function trace(url) {
    tracing.events = [];
    const complete = new Promise((resolve) => { tracing.done = resolve; });
    await browser.cdp("Tracing.start", {traceConfig: {includedCategories: ["devtools.timeline", "v8", "blink", "loading"], excludedCategories: ["*"]}, transferMode: "ReportEvents"});
    let loaded = null;
    try { loaded = await load(url); } finally { await browser.cdp("Tracing.end").catch(() => {}); await Promise.race([complete, sleep(10000)]); }
    const events = tracing.events;
    tracing.events = null;
    return {ms: loaded?.ms ?? null, work: mainThreadWork(events, url)};
  }

  const version = () => browser.cdp("Browser.getVersion");
  return {visit, restart, clearSiteData, load, loadCost, costLoad,
    costInventory: async () => costInventory(extension, companion ? await companion.costInventory() : null), trace, version, close: () => browser.close()};
}

const KIND = [[/^(EvaluateScript|FunctionCall|TimerFire|EventDispatch|v8\.|V8\.(Execute|Compile|Run|CallFunction)|RunMicrotasks)/, "script"],
  [/^ParseAuthorStyleSheet$/, "style sheets"], [/^(UpdateLayoutTree|RecalculateStyles)$/, "style recalc"], [/^Layout$/, "layout"],
  [/^ParseHTML$/, "HTML parse"], [/^(Paint|PrePaint|Layerize|UpdateLayer|CompositeLayers)/, "paint"], [/GC|Gc/, "garbage collection"]];
const kindOf = (name) => (KIND.find(([pattern]) => pattern.test(name)) || [null, "other"])[1];

/**
 * The page's main-thread self time by kind of work, from trace events: events nest on one thread, so each event's
 * own time is its duration less its children's. Script and style sheets are split by origin: the page's own, or the
 * extension file (content scripts and injected CSS run on the page's main thread); other work keeps its event name.
 * Milliseconds, largest first.
 */
export function mainThreadWork(events, url) {
  const parse = events.find((e) => e.name === "ParseHTML" && String(e.args?.beginData?.url || "").startsWith(url));
  if (!parse) return null;
  const list = events.filter((e) => e.ph === "X" && e.pid === parse.pid && e.tid === parse.tid && e.dur > 0).sort((a, b) => a.ts - b.ts || b.dur - a.dur);
  const totals = {}, stack = [];
  const close = (frame) => { totals[frame.key] = (totals[frame.key] || 0) + Math.max(0, frame.e.dur - frame.children) / 1000; };
  for (const e of list) {
    while (stack.length && e.ts >= stack.at(-1).e.ts + stack.at(-1).e.dur) close(stack.pop());
    const parent = stack.at(-1);
    if (parent) parent.children += e.dur;
    const source = String(e.args?.data?.url || e.args?.data?.styleSheetUrl || e.args?.data?.scriptName || "");
    const who = source ? (source.startsWith("chrome-extension:") ? `extension ${source.replace(/^chrome-extension:\/\/[^/]+\//, "")}` : "page") : parent?.who || "page";
    const kind = kindOf(e.name);
    stack.push({e, who, children: 0, key: kind === "script" || kind === "style sheets" ? `${kind} (${who})` : kind === "other" ? `other (${e.name})` : kind});
  }
  while (stack.length) close(stack.pop());
  return Object.fromEntries(Object.entries(totals).map(([k, v]) => [k, Math.round(v * 10) / 10]).sort((a, b) => b[1] - a[1]));
}

// The blend posture: Chrome's own privacy settings, set by the companion through chrome.privacy, nothing a page can see
// patched. WebRTC keeps to proxied routes (no host candidates); Do Not Track stays off, as in most Chromes. The other
// recommended controls (prediction, auditing, cookies, services) do not change what a fingerprinter reads.
export const BLEND = ["webrtc", "do-not-track"];

export async function setUpCompanion(browser, extension, level, sites, {blend = false} = {}) {
  const {cdp, evaluate} = browser;
  const loaded = await cdp("Extensions.loadUnpacked", {path: blend ? privacyBuild(extension) : extension});
  let worker = await attachWorker(cdp, loaded.id, {tries: 150});
  if (!worker) throw new Error("companion service worker did not start");
  const run = async (expression) => {
    for (let attempt = 0; ; attempt++) {
      try { return await evaluate(worker.sessionId, expression); } catch (error) {
        if (attempt >= 3) throw error;
        worker = await attachWorker(cdp, loaded.id, {tries: 50});
      }
    }
  };
  if (!await waitFor(async () => (await run("typeof __EGBackground")) === "object", 30000)) throw new Error("companion background never became ready");
  await run("__EGBackground.ready.then(() => true)");
  const sender = `{id: chrome.runtime.id, url: chrome.runtime.getURL("popup.html")}`;
  const act = (message) => run(`__EGBackground.handle(${JSON.stringify(message)}, ${sender})`);
  if (level === "strict") {
    const reply = await act({type: "set-default-mode", mode: "strict"});
    if (!reply || !reply.ok) throw new Error(`could not set Strict: ${JSON.stringify(reply)}`);
  } else if (level !== "standard") {
    for (const site of sites) {
      const reply = await act({type: "set-mode", mode: level, tabId: 1, tabUrl: `https://${site}/`});
      if (!reply || !reply.ok) throw new Error(`could not set ${level} on ${site}: ${JSON.stringify(reply)}`);
    }
  }
  if (blend) {
    if (await run(`chrome.permissions.contains({permissions: ["privacy"]})`) !== true) throw new Error("blend needs the privacy permission");
    // The companion takes privacy-control changes from its own settings page only (worker/messages.js handlePrivacy).
    const fromSettings = `{id: chrome.runtime.id, url: chrome.runtime.getURL("privacy.html"), frameId: 0}`;
    const reply = await run(`__EGBackground.handle(${JSON.stringify({type: "browser-privacy-apply", selected: BLEND})}, ${fromSettings})`);
    if (!reply || reply.complete !== true) throw new Error(`could not apply blend: ${JSON.stringify(reply && (reply.error || reply.state))}`);
    const webrtc = await run(`chrome.privacy.network.webRTCIPHandlingPolicy.get({}).then((d) => d.value)`);
    if (webrtc !== "disable_non_proxied_udp") throw new Error(`blend left WebRTC at ${webrtc}`);
  }
  return {costInventory: () => run(`Promise.all([
    chrome.declarativeNetRequest.getEnabledRulesets(), chrome.declarativeNetRequest.getDynamicRules(),
    chrome.declarativeNetRequest.getSessionRules(), chrome.scripting.getRegisteredContentScripts()
  ]).then(([enabledStaticIds, dynamic, session, registeredScripts]) => {
    const count = rules => ({rules: rules.length, regex: rules.filter(r => r.condition.regexFilter !== undefined).length});
    return {enabledStaticIds, dynamic: count(dynamic), session: count(session),
      registeredScripts: registeredScripts.map(({js, css}) => ({js, css}))};
  })`)};
}
