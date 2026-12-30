// Real-Chrome proof of the one button: a page broken on purpose by each kind of protection is whole after "Turn off on
// this site", stays whole across a browser restart, and is blocked again after "Turn back on". The malware list stays.
//   node tests/browser/native/chrome-off.mjs [--chrome PATH]
// Fixture lists, a throwaway profile and a local server only.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists} from "../../../scripts/build-browser.mjs";
import {launch, attachWorker, waitFor, waitForBackground, removeProfile, stockProfile, sleep, DEFAULT_CHROME} from "../support/cdp.mjs";

const here = path.dirname(fileURLToPath(import.meta.url)), root = path.resolve(here, "../../..");
const ci = process.argv.indexOf("--chrome"), bin = ci >= 0 ? process.argv[ci + 1] : DEFAULT_CHROME;
fs.mkdirSync(path.join(root, ".cache"), {recursive: true});
const work = fs.mkdtempSync(path.join(root, ".cache/off-"));
let failed = 0;
const check = (name, ok, detail) => { if (!ok) failed++; console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail === undefined ? "" : ` — ${JSON.stringify(detail)}`}`); };

let port = 0;
const page = () => `<!doctype html><title>fixture</title><main><h1>Article</h1>${"<p>Words about the article and nothing else.</p>".repeat(12)}
<div id="own-box">Sign-up box the owner hid</div></main>
<script>window.inline = 1</script>
<script src="http://tracker-fixture.test:${port}/tracker.js"></script>
<script src="http://malware-fixture.test:${port}/malware.js"></script>
<script src="/own.js"></script>
<script>setTimeout(() => document.body.insertAdjacentHTML("beforeend", '<div id="modal" style="position:fixed;inset:0;background:#0008;z-index:999"><div style="margin:15vh auto;width:420px;background:#fff;padding:30px"><button aria-label="Close" onclick="document.getElementById(\\'modal\\').remove()">&times;</button>Get our newsletter in your inbox every week <input placeholder="Your email"></div></div>'), 900)</script>`;
const server = http.createServer((req, res) => {
  const script = /^\/(tracker|malware|own)\.js/.exec(req.url);
  res.writeHead(200, {"content-type": script ? "text/javascript" : "text/html", "cache-control": "no-store"});
  res.end(script ? `window.${script[1]} = 1;` : page());
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
port = server.address().port;
const SITE = `http://publisher.example:${port}`, URL_ = `${SITE}/?utm_source=news&id=7`;

const dist = path.join(work, "dist/chrome");
build({out: path.dirname(dist), lists: loadLists(path.join(here, "../fixtures/feeds"), {allowSmall: true, allowMissing: true})});
const profile = path.join(work, "profile");
fs.mkdirSync(profile);
stockProfile(profile);

async function start() {
  const browser = launch({bin, profile, timeout: 20000, args: ["--no-proxy-server", "--host-resolver-rules=MAP * 127.0.0.1", "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable"]});
  const {cdp, evaluate} = browser;
  const {id} = await cdp("Extensions.loadUnpacked", {path: dist});
  const sw = await attachWorker(cdp, id);
  await waitForBackground(browser, sw.sessionId, {timeout: 60000});
  const worker = (code) => evaluate(sw.sessionId, code);
  await worker("__EGBackground.ready.then(() => true)");
  const open = async (url) => {
    const {targetId} = await cdp("Target.createTarget", {url});
    const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
    const tab = {targetId, eval: (code) => evaluate(sessionId, code),
      async load(next) { await cdp("Target.activateTarget", {targetId}); await cdp("Page.navigate", {url: next}, sessionId); await sleep(400); await tab.settled(); },
      settled: () => waitFor(() => evaluate(sessionId, `location.href !== "about:blank" && document.readyState === "complete"`), 15000),
      async click(selector) {
        const at = await evaluate(sessionId, `(() => { const e = document.querySelector(${JSON.stringify(selector)}); e.scrollIntoView({block: "center"}); const r = e.getBoundingClientRect(); return {x: r.x + r.width / 2, y: r.y + r.height / 2}; })()`);
        for (const type of ["mousePressed", "mouseReleased"]) await cdp("Input.dispatchMouseEvent", {type, ...at, button: "left", clickCount: 1}, sessionId);
      }};
    await tab.settled();
    return tab;
  };
  const tabId = () => worker(`chrome.tabs.query({}).then((t) => t.find((x) => (x.url || "").startsWith(${JSON.stringify(SITE)})).id)`);
  const popupFor = async () => {
    const popup = await open(`chrome-extension://${id}/popup.html?tab=${await tabId()}`);
    await waitFor(() => popup.eval(`Boolean(globalThis.__EGPopup) && __EGPopup.ready.then(() => true)`), 15000);
    return popup;
  };
  return {browser, cdp, worker, open, tabId, popupFor};
}
// What a person would see on the page, one entry per protection.
const STATE = `({inline: window.inline === 1, list: window.tracker === 1, ownRule: window.own === 1, hidden: (() => { const e = document.getElementById("own-box"); return Boolean(e) && e.checkVisibility(); })(), linkKept: location.search.includes("utm_source"), box: Boolean(document.getElementById("modal") && document.getElementById("modal").checkVisibility()), malware: window.malware === 1})`;
async function seen(site) { await site.load(URL_); await sleep(3500); return site.eval(STATE); }
const whole = (s) => s.inline && s.list && s.ownRule && s.hidden && s.linkKept && s.box && !s.malware;
const protectedAll = (s) => s.inline && !s.list && !s.ownRule && !s.hidden && !s.linkKept && !s.box && !s.malware;
const clicked = (popup, selector) => waitFor(() => popup.eval(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); return Boolean(e) && e.checkVisibility() && !e.disabled; })()`), 10000).then(() => popup.click(selector));

let run = await start();
try {
  let site = await run.open("about:blank");
  // The box rule is off until its switch is turned on in Options.
  const id = await run.worker("chrome.runtime.id");
  const options = await run.open(`chrome-extension://${id}/popup.html`);
  await waitFor(() => options.eval(`Boolean(globalThis.__EGPopup) && __EGPopup.ready.then(() => true)`), 15000);
  await options.eval(`document.getElementById("uninvited-on").click()`);
  await sleep(800);
  await site.load(URL_);
  const tab = await run.tabId();
  const sender = `{id: chrome.runtime.id, url: chrome.runtime.getURL("popup.html")}`;
  const rule = await run.worker(`__EGBackground.handle({type: "add-request-rule", tabUrl: ${JSON.stringify(URL_)}, host: "publisher.example", path: "/own.js", types: ["script"]}, ${sender})`);
  const hide = await run.worker(`__EGBackground.handle({type: "add-cosmetic", selector: "#own-box"}, {id: chrome.runtime.id, url: ${JSON.stringify(URL_)}, frameId: 0, tab: {id: ${tab}, url: ${JSON.stringify(URL_)}}})`);
  check("own rules added", !rule.error && !hide.error, {rule, hide});

  let state = await seen(site);
  check("before: list, own rule, hiding, link cleaning, box rule and malware list all act", protectedAll(state), state);
  let popup = await run.popupFor();
  await clicked(popup, "#pause");
  await sleep(1500);
  state = await seen(site);
  check("one click: the page is whole, malware still blocked", whole(state), state);
  const badge = await run.worker(`chrome.action.getBadgeText({tabId: ${await run.tabId()}})`);
  check("the toolbar icon says off", badge === "off", badge);

  await run.browser.close();
  await sleep(1000);
  run = await start();
  site = await run.open("about:blank");
  state = await seen(site);
  check("after a browser restart: still off", whole(state), state);

  popup = await run.popupFor();
  await clicked(popup, "#resume");
  await sleep(1500);
  state = await seen(site);
  check("turn back on: everything acts again", protectedAll(state), state);

  // No scripts is the setting that breaks the most pages: the same one click must lift it.
  await run.worker(`__EGBackground.handle({type: "set-mode", tabUrl: ${JSON.stringify(URL_)}, mode: "noscript"}, ${sender})`);
  state = await seen(site);
  check("No scripts breaks the page", !state.inline, state);
  popup = await run.popupFor();
  await clicked(popup, "#pause");
  await sleep(1500);
  state = await seen(site);
  check("one click lifts No scripts too", whole(state), state);
} finally {
  await run.browser.close();
  server.close();
  await removeProfile(work);
}
process.exit(failed ? 1 : 0);
