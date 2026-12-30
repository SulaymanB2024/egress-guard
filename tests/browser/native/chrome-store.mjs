// The Chrome Web Store zip, in a new Chrome profile with no internet: does it install, block, warn, survive a restart,
// and stand aside on a broken site in one step?
//   node tests/browser/native/chrome-store.mjs PACKAGE.zip [--chrome PATH]
// The store removes nothing and adds only the item's own key, which fixes the extension id. The test does the same: the
// folder it loads is the zip's own files, with `key` (from the receipt next to the zip) added to manifest.json.
// Every name resolves to a server in this process, so a tracker "reached" is a hit counted here.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {execFileSync} from "node:child_process";
import {DEFAULT_CHROME, attachWorker, launch, removeProfile, sleep, stockProfile, waitFor, waitForBackground} from "../support/cdp.mjs";

const argv = process.argv.slice(2), zip = path.resolve(argv[0] || "missing"), at = argv.indexOf("--chrome");
const chrome = at >= 0 ? argv[at + 1] : DEFAULT_CHROME;
const receipt = JSON.parse(fs.readFileSync(zip.replace(/\.zip$/, ".json"), "utf8"));
const TRACKERS = ["static.criteo.net", "sb.scorecardresearch.com", "ads.pubmatic.com"], THREAT = "ykyru.com";
const SITES = ["news.example", "shop.example"];
const results = [];
const check = (name, ok, detail = "") => { results.push({name, ok: Boolean(ok)}); console.log(`${ok ? "pass" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`); };

const work = fs.mkdtempSync(path.join(os.tmpdir(), "flypaper-store-"));
const profile = path.join(work, "profile"), raw = path.join(work, "zip"), installed = path.join(work, "installed");
let browser = null, server = null;
const hits = new Map(), errors = [];
try {
  const sha = crypto.createHash("sha256").update(fs.readFileSync(zip)).digest("hex");
  check("the zip is the one its receipt describes", sha === receipt.sha256, sha);
  execFileSync("unzip", ["-q", zip, "-d", raw]);
  check("manifest.json is at the root and has no key", !JSON.parse(fs.readFileSync(path.join(raw, "manifest.json"), "utf8")).key);
  fs.cpSync(raw, installed, {recursive: true});
  const manifest = JSON.parse(fs.readFileSync(path.join(installed, "manifest.json"), "utf8"));
  fs.writeFileSync(path.join(installed, "manifest.json"), JSON.stringify({...manifest, key: receipt.key}));

  server = http.createServer((request, response) => {
    const host = request.headers.host.replace(/:\d+$/, "");
    hits.set(host, (hits.get(host) || 0) + 1);
    if (SITES.includes(host) && request.url.startsWith("/article")) {
      response.writeHead(200, {"content-type": "text/html", "cache-control": "no-store"});
      response.end(`<!doctype html><title>Article</title><h1>Article</h1><script src="/own.js"></script>${TRACKERS.map(t => `<script src="http://${t}:${port}/x${Date.now()}.js"></script>`).join("")}<script src="http://${THREAT}:${port}/bad.js"></script>`);
    } else { response.writeHead(200, {"content-type": "text/javascript", "cache-control": "no-store"}); response.end(";"); }
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  fs.mkdirSync(profile); stockProfile(profile);

  const start = async () => {
    browser = launch({bin: chrome, profile, timeout: 30000, args: ["--no-proxy-server", "--window-size=1280,900",
      "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,OptimizationHints,MediaRouter,Translate",
      "--host-resolver-rules=MAP * 127.0.0.1"]});
    browser.on("Runtime.exceptionThrown", params => errors.push(String(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text).slice(0, 300)));
    return browser;
  };
  const open = async address => {
    const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true});
    await browser.cdp("Page.enable", {}, sessionId); await browser.cdp("Runtime.enable", {}, sessionId);
    const page = {targetId, sessionId, go: async to => {
      await browser.cdp("Page.navigate", {url: to}, sessionId);
      await waitFor(() => browser.evaluate(sessionId, "document.readyState==='complete' && location.href!=='about:blank'"), 10000);
      await sleep(300);
    }, run: expression => browser.evaluate(sessionId, expression)};
    await page.go(address); return page;
  };
  const wake = async id => {
    const worker = await attachWorker(browser.cdp, id);
    if (worker) await waitForBackground(browser, worker.sessionId);
    return worker;
  };
  const reached = async (page, address) => { hits.clear(); await page.go(address); return {trackers: TRACKERS.filter(t => hits.has(t)), threat: hits.has(THREAT), own: SITES.some(s => (hits.get(s) || 0) >= 2)}; };
  const url = site => `http://${site}:${port}/article?${Math.random()}`;

  await start();
  console.log((await browser.cdp("Browser.getVersion")).product);
  const bare = await browser.cdp("Extensions.loadUnpacked", {path: raw});
  check("the untouched zip installs", /^[a-p]{32}$/.test(bare.id));
  await browser.cdp("Extensions.uninstall", {id: bare.id});
  const {id} = await browser.cdp("Extensions.loadUnpacked", {path: installed});
  check("the item's key gives the id the rules name", id === receipt.extensionId, id);
  check("its worker starts", await wake(id));
  const own = `chrome-extension://${id}/`;
  let popup = await open(own + "popup.html");
  // A real mouse press on the button a person sees, in the popup page for that tab.
  const press = async (tab, selector) => {
    const view = await open(`${own}popup.html?tab=${tab}`);
    const ready = await waitFor(() => view.run(`(() => { const e = document.querySelector("${selector}"); return Boolean(e) && e.checkVisibility() && !e.disabled; })()`), 10000);
    assert.ok(ready, `${selector} is not on the popup`);
    const at = await view.run(`(() => { const e = document.querySelector("${selector}"); e.scrollIntoView({block: "center"}); const r = e.getBoundingClientRect(); return {x: r.x + r.width / 2, y: r.y + r.height / 2}; })()`);
    for (const type of ["mousePressed", "mouseReleased"]) await browser.cdp("Input.dispatchMouseEvent", {type, ...at, button: "left", clickCount: 1}, view.sessionId);
    await sleep(500);
  };
  const state = JSON.parse(await popup.run(`Promise.all([chrome.storage.local.get(null), chrome.permissions.getAll()]).then(([s, p]) => JSON.stringify({learner: s.egressGuardLearner || null, uninvited: s, granted: p.permissions, native: typeof chrome.runtime.sendNativeMessage, choices: chrome.runtime.getManifest().optional_permissions}))`));
  check("nothing beyond the listed permissions is granted", !state.granted.some(p => state.choices.includes(p)), state.granted.join(" "));
  check("the Mac app connection is absent", !state.choices.includes("nativeMessaging") && !state.granted.includes("nativeMessaging"));
  const welcome = await open(own + "welcome.html");
  check("the welcome page offers no learning switch", await waitFor(() => welcome.run("globalThis.__EGWelcome?.ready ? __EGWelcome.ready.then(() => !document.getElementById('learning-choice').checkVisibility()) : document.readyState === 'complete' && !document.getElementById('learning-choice').checkVisibility()"), 5000));

  const page = await open(url(SITES[0]));
  let seen = await reached(page, url(SITES[0]));
  check("trackers are blocked and the page's own script loads", !seen.trackers.length && seen.own, seen.trackers.join(" "));
  check("a script from a dangerous site is blocked", !seen.threat);
  await sleep(1000);
  const kept = JSON.parse(await popup.run("chrome.storage.local.get(null).then(s => JSON.stringify(s))"));
  const naming = Object.entries(kept).filter(([, value]) => JSON.stringify(value).includes(SITES[0]));
  check("nothing about learning is stored", !Object.keys(kept).some(key => /learn/i.test(key)), Object.keys(kept).join(" "));
  check("the site visited is not written down", !naming.length, naming.map(([key, value]) => `${key}: ${JSON.stringify(value).slice(0, 300)}`).join(" "));

  const bad = `http://${THREAT}:${port}/login?next=1#top`;
  hits.clear(); await page.go(bad);
  const shown = await page.run("location.href");
  check("a dangerous address opens the warning page instead", shown.startsWith(own + "warning.html") && !hits.has(THREAT), shown.replace(own, ""));
  check("the warning page names the address", await waitFor(() => page.run(`document.body.innerText.includes(${JSON.stringify(THREAT)})`), 5000));

  const tabId = async part => popup.run(`chrome.tabs.query({}).then(t => t.find(x => (x.url || "").includes(${JSON.stringify(part)}))?.id)`);
  await page.go(url(SITES[0]));
  await press(await tabId(SITES[0]), "#pause");
  check("one click on the popup's button turns the site off", true);
  await sleep(1500);
  seen = await reached(page, url(SITES[0]));
  check("everything that could break that site now loads", seen.trackers.length === TRACKERS.length, seen.trackers.join(" "));
  check("dangerous sites stay blocked there", !seen.threat);
  seen = await reached(page, url(SITES[1]));
  check("other sites stay protected", !seen.trackers.length && seen.own);

  await browser.close(); browser = null;
  await start();
  let again = await attachWorker(browser.cdp, id, {tries: 15});
  if (!again) await browser.cdp("Extensions.loadUnpacked", {path: installed});
  console.log(again ? "      Chrome brought the extension back by itself" : "      Chrome drops test-loaded extensions at exit; loaded again into the same profile");
  await wake(id);
  const later = await open(url(SITES[1]));
  seen = await reached(later, url(SITES[1]));
  check("after a restart trackers are still blocked", !seen.trackers.length && seen.own);
  seen = await reached(later, url(SITES[0]));
  check("after a restart the site turned off is still off", seen.trackers.length === TRACKERS.length && !seen.threat);
  await later.go(bad);
  check("after a restart the warning page still opens", (await later.run("location.href")).startsWith(own + "warning.html"));
  popup = await open(own + "popup.html");
  await later.go(url(SITES[0]));
  await press(await tabId(SITES[0]), "#resume");
  await sleep(1500);
  seen = await reached(later, url(SITES[0]));
  check("turning the site back on blocks again", !seen.trackers.length);
  check("no page or worker threw an error", !errors.length, errors.slice(0, 3).join(" | "));
} catch (error) {
  check(`the run finished: ${error.message}`, false);
} finally {
  if (browser) await browser.close().catch(() => {});
  server?.close(); server?.closeAllConnections?.();
  await removeProfile(work);
}
const failed = results.filter(r => !r.ok).length;
console.log(`${results.length - failed} of ${results.length} passed`);
assert.ok(results.length > 5);
process.exit(failed ? 1 : 0);
