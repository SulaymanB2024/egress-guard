// Opt-in training crawl for the offline URL classifier. NOT part of `node --test`; it contacts the public sites below.
//   node tests/browser/native/telemetry-crawl.mjs [--feeds DIR] [--chrome PATH] [--out FILE.jsonl] [--settle MS] [--sites N] [--from I]
//
// Builds the Chrome companion with the full lists, then visits each site once in headless Chrome with a throwaway
// profile and no proxy, the way real-sites.mjs does: read-only, it never clicks, types, signs in or accepts anything.
// The companion's learning telemetry (core/telemetry.js) goes to a local sink standing in for the guard's /learn
// endpoint (egress-guard.invalid is mapped to it; every other name resolves normally) and each batch is appended to
// --out as one JSON line. learn/browser_classifier.py reads those lines with --batches until the owner's own telemetry
// has built up in the learning store.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists, loadFilters, defaultFeedsDir, defaultFiltersDir} from "../../../scripts/build-browser.mjs";
import {launch, attachWorker, sleep, DEFAULT_CHROME} from "../support/cdp.mjs";
import {SITES as TRIAL_SITES} from "./real-sites.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const argv = process.argv.slice(2);
const opt = (name, fallback = null) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : fallback; };

// Popular public pages across news, shopping, food, tech, sport, travel, health and reference.
const EXTRA = ["https://www.nytimes.com/", "https://www.washingtonpost.com/", "https://www.bbc.com/news", "https://www.reuters.com/",
  "https://apnews.com/", "https://www.usatoday.com/", "https://www.nbcnews.com/", "https://www.cbsnews.com/", "https://abcnews.go.com/",
  "https://www.latimes.com/", "https://www.forbes.com/", "https://www.businessinsider.com/", "https://www.cnbc.com/", "https://www.theverge.com/",
  "https://techcrunch.com/", "https://www.wired.com/", "https://arstechnica.com/", "https://www.engadget.com/", "https://www.cnet.com/",
  "https://www.zdnet.com/", "https://mashable.com/", "https://www.buzzfeed.com/", "https://www.huffpost.com/", "https://www.vox.com/",
  "https://slate.com/", "https://people.com/", "https://www.tmz.com/", "https://www.espn.com/", "https://www.cbssports.com/",
  "https://bleacherreport.com/", "https://www.imdb.com/", "https://www.rottentomatoes.com/", "https://www.ign.com/", "https://www.gamespot.com/",
  "https://www.pcgamer.com/", "https://www.tomshardware.com/", "https://www.walmart.com/", "https://www.target.com/", "https://www.bestbuy.com/",
  "https://www.ebay.com/", "https://www.etsy.com/", "https://www.homedepot.com/", "https://www.lowes.com/", "https://www.macys.com/",
  "https://www.wayfair.com/", "https://www.tripadvisor.com/", "https://www.booking.com/", "https://www.expedia.com/", "https://www.kayak.com/",
  "https://www.yelp.com/", "https://www.zillow.com/", "https://www.realtor.com/", "https://www.webmd.com/", "https://www.healthline.com/",
  "https://www.mayoclinic.org/", "https://www.simplyrecipes.com/", "https://www.seriouseats.com/", "https://www.epicurious.com/",
  "https://www.delish.com/", "https://www.bonappetit.com/", "https://www.merriam-webster.com/", "https://www.dictionary.com/",
  "https://www.wikihow.com/Main-Page", "https://www.investopedia.com/", "https://www.nerdwallet.com/", "https://www.accuweather.com/",
  "https://www.wunderground.com/", "https://www.theatlantic.com/", "https://www.newyorker.com/", "https://www.vogue.com/", "https://www.gq.com/",
  "https://www.cosmopolitan.com/", "https://www.elle.com/", "https://www.menshealth.com/", "https://www.runnersworld.com/",
  "https://www.popularmechanics.com/", "https://www.space.com/", "https://www.livescience.com/", "https://www.nationalgeographic.com/",
  "https://www.history.com/", "https://www.thekitchn.com/", "https://www.foodandwine.com/", "https://www.marthastewart.com/",
  "https://www.bhg.com/", "https://www.hgtv.com/", "https://www.apartmenttherapy.com/", "https://www.motortrend.com/", "https://www.caranddriver.com/",
  "https://www.edmunds.com/", "https://www.kbb.com/", "https://www.cars.com/"];

const chromeBin = opt("--chrome", DEFAULT_CHROME);
const feeds = path.resolve(opt("--feeds", defaultFeedsDir()));
const settle = Number(opt("--settle", "8000"));
const urls = [...new Set([...TRIAL_SITES.map((s) => s.url), ...EXTRA])].slice(0, Number(opt("--sites", "1000")));
fs.mkdirSync(path.join(root, ".cache"), {recursive: true});
const out = path.resolve(opt("--out", path.join(root, ".cache", `telemetry-crawl-${new Date().toISOString().slice(0, 10)}.jsonl`)));
const work = fs.mkdtempSync(path.join(root, ".cache", "crawl-build-"));

let batches = 0;
const sink = http.createServer((req, res) => {
  const host = (req.headers.host || "").replace(/:\d+$/, "");
  if (host !== "egress-guard.invalid" || req.url !== "/learn" || req.method !== "POST") { res.writeHead(404); res.end(); return; }
  let body = "";
  req.on("data", (c) => { body += c; });
  req.on("end", () => {
    try { JSON.parse(body); fs.appendFileSync(out, body.replace(/\n/g, " ") + "\n"); batches++; } catch {}
    res.writeHead(204); res.end();
  });
});
await new Promise((r) => sink.listen(0, "127.0.0.1", r));
const port = sink.address().port;

let browser = null, build0 = null;
const from = Number(opt("--from", "0"));
async function start() {
  const profile = fs.mkdtempSync(path.join(work, "profile-"));
  browser = launch({bin: chromeBin, profile, timeout: 45000, args: ["--no-proxy-server", `--host-resolver-rules=MAP egress-guard.invalid 127.0.0.1:${port}`,
    "--disable-features=HttpsFirstBalancedModeAutoEnable,OptimizationHints,MediaRouter,Translate", "--window-size=1280,900"]});
  await browser.cdp("Browser.getVersion");
  const loaded = await browser.cdp("Extensions.loadUnpacked", {path: path.join(work, "dist", "chrome")});
  if (loaded.id !== build0.extensionId) throw new Error(`unexpected extension id ${loaded.id}`);
  const sw = await attachWorker(browser.cdp, loaded.id);
  await browser.evaluate(sw.sessionId, "__EGBackground.ready.then(() => __EGBackground.learning.loaded())");
  return loaded.id;
}
async function flush(extId) {
  const worker = await attachWorker(browser.cdp, extId, {tries: 10}).catch(() => null);
  if (worker) await Promise.race([browser.evaluate(worker.sessionId, "__EGBackground.learning.flush()").catch(() => {}), sleep(15000)]);
}
try {
  const lists = loadLists(feeds, {log: (m) => console.log(`note: ${m}`)});
  const filters = await loadFilters(defaultFiltersDir(), {offline: true, log: (m) => console.log(`note: ${m}`)});
  build0 = build({out: path.join(work, "dist"), lists, filters});
  let extId = await start();
  console.log(`crawling ${urls.length - from} sites; batches -> ${out}`);
  for (let i = from; i < urls.length; i++) {
    const url = urls[i];
    try {
      const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
      const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true});
      await Promise.race([browser.cdp("Page.navigate", {url}, sessionId), sleep(20000)]);
      await sleep(settle);
      await Promise.race([browser.evaluate(sessionId, "window.scrollTo(0, document.body.scrollHeight / 2)").catch(() => {}), sleep(2000)]);
      await sleep(1500);
      await Promise.race([browser.cdp("Target.closeTarget", {targetId}).catch(() => {}), sleep(5000)]);
    } catch (error) {
      // A hung browser: keep what it collected if it still answers, then start a fresh one and go on.
      console.log(`  ${url}: ${error.message.split("\n")[0]}; restarting Chrome`);
      await flush(extId).catch(() => {});
      await browser.close();
      extId = await start();
    }
    if (i % 10 === 9 || i === urls.length - 1) {
      await flush(extId);
      console.log(`  ${i + 1}/${urls.length} sites, ${batches} batches`);
    }
  }
} finally {
  if (browser) await browser.close();
  sink.close();
  fs.rmSync(work, {recursive: true, force: true});
  console.log(`done: ${batches} batches in ${out}`);
}
