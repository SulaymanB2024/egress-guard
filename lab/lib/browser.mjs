// A disposable headless Chrome pointed at the lab server, optionally with the Egress Guard companion at a given
// protection level. Callers see four verbs: visit, restart, clearSiteData, close. Profiles are throwaway
// directories; the user's own Chrome profile is never touched.
import fs from "node:fs";
import {execFileSync} from "node:child_process";
import {launch, attachWorker, waitFor, sleep} from "../../tests/browser/cdp.mjs";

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
 * Open Chrome. `level` is null for plain Chrome, or a protection level for the companion in `extension`.
 * `sites` are the publisher sites a per-site level is applied to. `blockedHosts` simulates a DNS filter.
 */
export async function openBrowser({chrome, profile, port, spki, extension = null, level = null, sites = [], blockedHosts = []}) {
  if (level && !PROTECTION.has(level)) throw new Error(`unknown protection level ${level}`);
  if (level && !extension) throw new Error("a protection level needs the companion build");
  fs.mkdirSync(profile, {recursive: true});
  const rules = [...blockedHosts.map((host) => `MAP ${host} ~NOTFOUND`), `MAP * 127.0.0.1:${port}`].join(", ");
  const args = [`--host-resolver-rules=${rules}`, `--ignore-certificate-errors-spki-list=${spki}`, "--no-proxy-server",
    "--disable-quic", "--window-size=1440,900", "--lang=en-US", ...personLike(chrome)];
  let browser, page;
  const network = {sent: 0, blocked: 0, failed: 0};

  async function start() {
    browser = launch({bin: chrome, profile, args, timeout: 30000});
    await browser.cdp("Browser.getVersion");
    if (extension) await setUpCompanion(browser, extension, level, sites);
    const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
    page = (await browser.cdp("Target.attachToTarget", {targetId, flatten: true})).sessionId;
    await browser.cdp("Page.enable", {}, page);
    await browser.cdp("Network.enable", {}, page);
    browser.on("Network.requestWillBeSent", (_, session) => { if (session === page) network.sent++; });
    browser.on("Network.loadingFailed", (params, session) => {
      if (session !== page) return;
      if (/BLOCKED_BY_CLIENT|NAME_NOT_RESOLVED/.test(params.errorText || "")) network.blocked++; else network.failed++;
    });
  }
  await start();


  /**
   * Navigate and wait for the lab page's `window.__labDone` promise; returns its value. Redirect chains are
   * followed until `until(href)` accepts the address. A navigation that is blocked or stalls returns
   * {blocked: true, href} instead of throwing.
   */
  async function visit(url, {until = () => true, timeout = 20000} = {}) {
    await browser.cdp("Page.navigate", {url}, page);
    const end = Date.now() + timeout;
    let lastHref = "", since = Date.now();
    while (Date.now() < end) {
      let state = null;
      try { state = await browser.evaluate(page, "({href: location.href, ready: typeof window.__labDone === 'object', complete: document.readyState === 'complete'})"); } catch {}
      if (state) {
        if (state.href !== lastHref) { lastHref = state.href; since = Date.now(); }
        if (state.ready && until(state.href)) {
          try { return await browser.evaluate(page, "Promise.race([window.__labDone, new Promise((r) => setTimeout(() => r({timeout: true}), 15000))])"); } catch {}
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
  async function loadCost(url, n) {
    const out = [];
    for (let i = 0; i < n; i++) {
      Object.assign(network, {sent: 0, blocked: 0, failed: 0});
      await browser.cdp("Network.setCacheDisabled", {cacheDisabled: true}, page);
      const done = await visit(url);
      const ms = await browser.evaluate(page, "(performance.getEntriesByType('navigation')[0] || {}).loadEventEnd || null").catch(() => null);
      out.push({ms, ...network, ok: !done.blocked});
    }
    await browser.cdp("Network.setCacheDisabled", {cacheDisabled: false}, page);
    return out;
  }

  const version = () => browser.cdp("Browser.getVersion");
  return {visit, restart, clearSiteData, loadCost, version, close: () => browser.close()};
}

async function setUpCompanion(browser, extension, level, sites) {
  const {cdp, evaluate} = browser;
  const loaded = await cdp("Extensions.loadUnpacked", {path: extension});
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
}
