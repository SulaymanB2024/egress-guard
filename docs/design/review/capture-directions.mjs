// Headless capture of the companion's popup, privacy report and welcome page, light and dark, with stubbed extension
// APIs and the fixtures in ext-fixtures.mjs. For design reviews; files are named a-<page>-<width>-<scheme>.png.
// node docs/design/review/capture-directions.mjs <out dir> [filter, a regular expression]
// EG_SRC=<dir> captures another copy of browser/ (an older commit's, for the "before" side).
// EG_OPT_CSS=<file> injects a stylesheet after the page's own (palette trials); EG_PREFIX names the files (default "a").
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {fileURLToPath, pathToFileURL} from "node:url";
import {launch, sleep} from "../../../tests/browser/cdp.mjs";
import * as fx from "./ext-fixtures.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../../..");
const out = path.resolve(process.argv[2] || path.join(here, "directions"));
const filter = process.argv[3] || "";
const OPT = process.env.EG_OPT_CSS ? fs.readFileSync(process.env.EG_OPT_CSS, "utf8") : "";
fs.mkdirSync(out, {recursive: true});
const src = path.resolve(process.env.EG_SRC || path.join(repo, "browser"));
const page = (f) => pathToFileURL(path.join(src, f)).href;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "eg-directions-"));
const {cdp, close} = launch({profile, args: ["--allow-file-access-from-files", "--hide-scrollbars", "--disable-gpu"]});

async function shoot(url, width, scheme, init, file, {height = 900, popup = false, setup = ""} = {}) {
  const {targetId} = await cdp("Target.createTarget", {url: "about:blank", background: true});
  const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
  await cdp("Page.enable", {}, sessionId);
  await cdp("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: width <= 400 ? 2 : 1, mobile: width < 600 && !popup}, sessionId);
  await cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]}, sessionId);
  if (OPT) init = (init || "") + `;document.addEventListener("DOMContentLoaded",()=>{const s=document.createElement("style");s.textContent=${JSON.stringify(OPT)};document.head.append(s);});`;
  if (init) await cdp("Page.addScriptToEvaluateOnNewDocument", {source: init}, sessionId);
  await cdp("Page.navigate", {url}, sessionId);
  const ev = async (expression) => (await cdp("Runtime.evaluate", {expression, returnByValue: true, awaitPromise: true}, sessionId)).result.value;
  // Ready when the page has loaded and its height has held still, so a slow machine cannot capture a half-drawn view.
  for (let i = 0, last = 0, still = 0; i < 60 && still < 4; i++) {
    await sleep(120);
    const now = await ev("document.readyState === 'complete' && !/^Checking/.test((document.getElementById('status-word') || {}).textContent || '') ? document.body.getBoundingClientRect().height : 0").catch(() => 0);
    still = now && now === last ? still + 1 : 0; last = now;
  }
  if (setup) { await ev(setup); await sleep(300); }
  const h = await ev(popup ? "Math.ceil(document.body.getBoundingClientRect().height)" : "Math.max(document.documentElement.scrollHeight, document.body.scrollHeight)");
  const err = await ev("(document.getElementById('error') && !document.getElementById('error').hidden) ? document.getElementById('error').textContent : ''");
  const {data} = await cdp("Page.captureScreenshot", {format: "png", captureBeyondViewport: true, clip: {x: 0, y: 0, width, height: h, scale: 1}}, sessionId);
  fs.writeFileSync(path.join(out, file), Buffer.from(data, "base64"));
  await cdp("Target.closeTarget", {targetId});
  console.log("ok", file, h, err);
}

const details = (tab) => `document.getElementById("advanced-toggle").click();document.getElementById("tab-${tab}").click()`;
const popups = [["main", fx.REAL, fx.REAL_PAGE], ["threat", fx.REAL_THREAT, fx.REAL_PAGE], ["clean", fx.REAL_CLEAN, fx.REAL_PAGE],
  ["paused", {...fx.REAL, paused: Date.now() + 9e5}, {...fx.REAL_PAGE, paused: true}],
  ...["page", "blocked", "learning", "settings"].map((tab) => [`details-${tab}`, fx.REAL, fx.REAL_PAGE, details(tab)])];
const pages = [["privacy", "privacy.html", fx.privacyStub()], ["welcome", "welcome.html", fx.WELCOME_STUB],
  ...fx.PAGES.filter((p) => !["welcome", "privacy"].includes(p[0])).map(([n, f, tail, stub, setup]) => [n, f, stub, tail, setup])];
try {
  const d = process.env.EG_PREFIX || "a";
  const jobs = [];
  const add = (file, ...args) => { if (!filter || new RegExp(filter).test(file)) jobs.push(() => shoot(...args.slice(0, 4), file, args[4])); };
  for (const scheme of ["light", "dark"]) {
    for (const [name, state, pg, setup] of popups) {
      add(`${d}-popup-${name}-${scheme}.png`, page("popup.html"), 390, scheme,
        fx.popupStub(state, pg, "https://www.news.example/politics/2026/12/council-budget"), {height: 600, popup: true, setup});
    }
    for (const [name, f, stub, tail, setup] of pages) for (const w of [390, 1440]) {
      add(`${d}-${name}-${w}-${scheme}.png`, page(f) + (tail || ""), w, scheme, stub, {setup});
    }
  }
  // Eight tabs of one browser at a time: most of a shot is waiting for the page to hold still.
  await Promise.all(Array.from({length: 8}, async () => { while (jobs.length) await jobs.shift()(); }));
} finally {
  await close();
  fs.rmSync(profile, {recursive: true, force: true});
}
