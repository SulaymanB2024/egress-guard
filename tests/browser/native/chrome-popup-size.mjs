// Opens the real toolbar popup in headless Chrome and checks its size. Loading popup.html in a tab cannot catch a
// collapsed popup: Chrome sizes the popup window from the page, while a tab gives the page a window size.
//   node tests/browser/native/chrome-popup-size.mjs <chrome-build-dir> [--shot FILE.png]
// Throwaway profile; the only page is a local server on 127.0.0.1.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitFor, waitForBackground, removeProfile, stockProfile, sleep} from "../support/cdp.mjs";

const folder = path.resolve(process.argv[2] || "dist-browser/chrome");
const at = process.argv.indexOf("--shot"), shot = at >= 0 ? process.argv[at + 1] : null;
const cache = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../.cache");
fs.mkdirSync(cache, {recursive: true});
const profile = fs.mkdtempSync(path.join(cache, "popup-size-"));
const server = http.createServer((req, res) => { res.setHeader("content-type", "text/html"); res.end("<!doctype html><title>fixture</title><h1>Article</h1><p>Words.</p>"); });
await new Promise((done) => server.listen(0, "127.0.0.1", done));
let browser, failed = 0;
const check = (name, ok, detail) => { if (!ok) failed++; console.log(`${ok ? "PASS" : "FAIL"} ${name} — ${JSON.stringify(detail)}`); };
try {
  stockProfile(profile);
  browser = launch({profile, args: ["--window-size=1280,900"]});
  const {cdp, evaluate} = browser;
  const {id} = await cdp("Extensions.loadUnpacked", {path: folder});
  const worker = await attachWorker(cdp, id);
  await waitForBackground(browser, worker.sessionId);
  const page = (await cdp("Target.getTargets")).targetInfos.find((t) => t.type === "page" && t.url === "about:blank");
  const tab = (await cdp("Target.attachToTarget", {targetId: page.targetId, flatten: true})).sessionId;
  await cdp("Page.navigate", {url: `http://article.localhost:${server.address().port}/`}, tab);
  await cdp("Target.activateTarget", {targetId: page.targetId});
  await sleep(1000);
  evaluate(worker.sessionId, "chrome.windows.getLastFocused().then(w => chrome.action.openPopup({windowId: w.id}))").catch((e) => console.log(`openPopup: ${e.message}`));
  let target;
  await waitFor(async () => target = (await cdp("Target.getTargets")).targetInfos.find((t) => t.url.startsWith(`chrome-extension://${id}/popup.html`)), 15000);
  if (!target) throw new Error("the popup did not open");
  const {sessionId} = await cdp("Target.attachToTarget", {targetId: target.targetId, flatten: true});
  await sleep(1500);
  const size = await evaluate(sessionId, `({window: innerWidth, height: innerHeight, body: document.body.getBoundingClientRect().width,
    wanted: parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--popup-w")), overflow: document.documentElement.scrollWidth - innerWidth})`);
  check("the popup opens at its full width", size.window >= size.wanted && size.body === size.wanted, size);
  check("nothing spills sideways", size.overflow <= 0, size.overflow);
  check("the popup is no taller than Chrome allows", size.height > 100 && size.height <= 600, size.height);
  if (shot) fs.writeFileSync(shot, Buffer.from((await cdp("Page.captureScreenshot", {format: "png"}, sessionId)).data, "base64"));
} finally {
  if (browser) await browser.close();
  server.close();
  await removeProfile(profile);
}
process.exitCode = failed ? 1 : 0;
