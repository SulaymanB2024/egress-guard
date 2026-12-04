// Headless capture of the companion's popup, privacy report and welcome page in each design direction (?d=a, ?d=b),
// with stubbed extension APIs and the fixtures in ext-fixtures.mjs. Review builds only.
// node docs/design/review/capture-directions.mjs <out dir> [filter]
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
fs.mkdirSync(out, {recursive: true});
const page = (f) => pathToFileURL(path.join(repo, "browser", f)).href;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "eg-directions-"));
const {cdp, close} = launch({profile, args: ["--allow-file-access-from-files", "--hide-scrollbars", "--disable-gpu"]});

async function shoot(url, width, scheme, init, file, {height = 900, popup = false, setup = ""} = {}) {
  const {targetId} = await cdp("Target.createTarget", {url: "about:blank", background: true});
  const {sessionId} = await cdp("Target.attachToTarget", {targetId, flatten: true});
  await cdp("Page.enable", {}, sessionId);
  await cdp("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: width <= 400 ? 2 : 1, mobile: width < 600 && !popup}, sessionId);
  await cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]}, sessionId);
  if (init) await cdp("Page.addScriptToEvaluateOnNewDocument", {source: init}, sessionId);
  await cdp("Page.navigate", {url}, sessionId);
  await sleep(1600);
  const ev = async (expression) => (await cdp("Runtime.evaluate", {expression, returnByValue: true, awaitPromise: true}, sessionId)).result.value;
  if (setup) { await ev(setup); await sleep(300); }
  const h = await ev(popup ? "Math.ceil(document.body.getBoundingClientRect().height)" : "Math.max(document.documentElement.scrollHeight, document.body.scrollHeight)");
  const err = await ev("(document.getElementById('error') && !document.getElementById('error').hidden) ? document.getElementById('error').textContent : ''");
  const {data} = await cdp("Page.captureScreenshot", {format: "png", captureBeyondViewport: true, clip: {x: 0, y: 0, width, height: h, scale: 1}}, sessionId);
  fs.writeFileSync(path.join(out, file), Buffer.from(data, "base64"));
  await cdp("Target.closeTarget", {targetId});
  console.log("ok", file, h, err);
}

const popups = [["main", fx.REAL, fx.REAL_PAGE], ["threat", fx.REAL_THREAT, fx.REAL_PAGE], ["clean", fx.REAL_CLEAN, fx.REAL_PAGE]];
const pages = [["privacy", "privacy.html", fx.privacyStub()], ["welcome", "welcome.html", fx.WELCOME_STUB]];
try {
  for (const d of ["a", "b"]) for (const scheme of ["light", "dark"]) {
    for (const [name, state, pg] of popups) {
      const file = `${d}-popup-${name}-${scheme}.png`;
      if (filter && !file.includes(filter)) continue;
      await shoot(page("popup.html") + `?d=${d}`, 360, scheme, fx.popupStub(state, pg, "https://www.news.example/politics/2026/12/council-budget"), file, {height: 600, popup: true});
    }
    for (const [name, f, stub] of pages) for (const w of [390, 1440]) {
      const file = `${d}-${name}-${w}-${scheme}.png`;
      if (filter && !file.includes(filter)) continue;
      await shoot(page(f) + `?d=${d}`, w, scheme, stub, file);
    }
  }
} finally {
  await close();
  fs.rmSync(profile, {recursive: true, force: true});
}
