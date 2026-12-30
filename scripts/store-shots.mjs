// The Chrome Web Store pictures, taken from the packaged extension on made-up pages.
//   node scripts/store-shots.mjs PACKAGE.zip [--out docs/store/images] [--chrome PATH]
// The zip is loaded into a throwaway headless profile with no internet. chrome.declarativeNetRequest.testMatchOutcome,
// which only a copy loaded from a folder has, is removed first, so every screen is the one a store install shows.
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {DEFAULT_CHROME, attachWorker, launch, removeProfile, sleep, stockProfile, waitFor, waitForBackground} from "../tests/browser/support/cdp.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2), option = (name, or) => argv.includes(name) ? argv[argv.indexOf(name) + 1] : or;
const zip = path.resolve(argv[0]), out = path.resolve(option("--out", path.join(ROOT, "docs/store/images")));
const receipt = JSON.parse(fs.readFileSync(zip.replace(/\.zip$/, ".json"), "utf8"));
const STORE_INSTALL = `try { Object.defineProperty(chrome.declarativeNetRequest, "testMatchOutcome", {value: undefined, configurable: true}); } catch {}\n`;
const SITE = "harborpost.example", WARNED = "free-gift-claim.example";

// Real ad servers' names, answered by the local server below with made-up ads.
const ADS = {
  "securepubads.g.doubleclick.net": `<div style="background:#c62828;color:#fff;padding:22px 18px;text-align:center;font:800 27px/1.15 Arial">HOT TUBS 70% OFF!<br><span style="background:#ffeb3b;color:#111;font-size:16px;padding:7px 16px;border-radius:4px;display:inline-block;margin-top:12px">SHOP NOW</span></div>`,
  "static.criteo.net": `<div style="background:#1b5e20;color:#fff;padding:26px 12px;text-align:center;font:800 21px/1.2 Arial;height:250px;box-sizing:border-box">Still thinking about those shoes?<br><span style="background:#fff;color:#1b5e20;font-size:14px;padding:8px 14px;border-radius:99px;display:inline-block;margin-top:46px">They miss you</span></div>`,
  "ads.pubmatic.com": `<div style="background:#4527a0;color:#fff;padding:18px;text-align:center;font:800 22px/1.2 Arial">A flat lawn in a day <span style="white-space:nowrap;display:inline-block;background:#ff9800;color:#111;font-size:14px;padding:7px 12px;border-radius:4px;margin-left:10px">LEARN MORE</span></div>`,
};
const slot = host => `<div class="slot"><script src="http://${host}/serve.js"></script></div>`;
const [TOP, SIDE, LOW] = Object.keys(ADS);
const ARTICLE = `<!doctype html><meta charset="utf-8"><title>Harbor Post</title><style>
body{margin:0;background:#fff;color:#1c1c1c;font:17px/1.55 Georgia,serif}header{border-bottom:1px solid #ddd;padding:16px 34px;font:700 25px Georgia,serif}
header small{float:right;font:13px/32px -apple-system,sans-serif;color:#777}main{padding:22px 34px}.cols{display:flex;gap:26px}.cols article{flex:1}.side{width:190px}.side:not(:has(.slot>div)){display:none}
h1{font-size:34px;line-height:1.14;margin:4px 0 10px}.by{font:13px -apple-system,sans-serif;color:#777;margin:0 0 16px}svg{width:100%;display:block;margin:0 0 16px}p{margin:0 0 14px}.slot>div{margin:0 0 18px}</style>
<header>Harbor Post<small>Tuesday</small></header><main>${slot(TOP)}<div class="cols"><article><h1>The ferry is back, and so is the morning crowd</h1><p class="by">By the city desk</p>
<svg viewBox="0 0 640 250"><rect width="640" height="250" fill="#cfe3ec"/><circle cx="505" cy="68" r="28" fill="#fbe3a6"/><path d="M0 142 90 98l80 36 110-64 130 72 90-34 140 46v60H0z" fill="#8fb0bd"/><rect y="164" width="640" height="86" fill="#4f8296"/><path d="M196 168h230l-26 34H222z" fill="#fff"/><rect x="238" y="138" width="142" height="30" fill="#f4f1ea"/><rect x="292" y="112" width="28" height="26" fill="#c8553d"/><path d="M252 148h16v10h-16zm28 0h16v10h-16zm28 0h16v10h-16zm28 0h16v10h-16z" fill="#4f8296"/><path d="M0 214h640M60 232h520" stroke="#7ba7b8" stroke-width="3"/></svg>
<p>The first boat left the north pier at six, ten minutes late and nearly full.</p>${slot(LOW)}<p>Riders had waited since March, when the old landing closed for repairs. The new one is wider, and it has a roof.</p><p>“I forgot how quiet it is,” said one, holding a coffee and a folded bicycle.</p><p>Boats run every half hour until nine.</p></article><aside class="side">${slot(SIDE)}</aside></div></main>`;

const work = fs.mkdtempSync(path.join(os.tmpdir(), "flypaper-shots-")), dir = path.join(work, "ext"), profile = path.join(work, "profile");
fs.mkdirSync(dir); fs.mkdirSync(profile); fs.mkdirSync(out, {recursive: true}); stockProfile(profile);
execFileSync("unzip", ["-q", zip, "-d", dir]);
const manifest = path.join(dir, "manifest.json"), worker = path.join(dir, "background.js");
fs.writeFileSync(manifest, JSON.stringify({...JSON.parse(fs.readFileSync(manifest, "utf8")), key: receipt.key}));
fs.writeFileSync(worker, STORE_INSTALL + fs.readFileSync(worker, "utf8"));
const server = http.createServer((request, response) => {
  const ad = ADS[request.headers.host], page = request.headers.host === SITE && request.url.startsWith("/ferry");
  response.writeHead(200, {"content-type": page ? "text/html" : "text/javascript", "cache-control": "no-store"});
  response.end(page ? ARTICLE : ad ? `document.currentScript.insertAdjacentHTML("afterend", ${JSON.stringify(ad)})` : ";");
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const browser = launch({bin: option("--chrome", DEFAULT_CHROME), profile, timeout: 30000, args: ["--no-proxy-server",
  "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable", `--host-resolver-rules=MAP * 127.0.0.1:${server.address().port}`]});

const open = async (url, width, height, scale = 2) => {
  const {targetId} = await browser.cdp("Target.createTarget", {url: "about:blank"});
  const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId, flatten: true});
  const cdp = (method, params = {}) => browser.cdp(method, params, sessionId), run = code => browser.evaluate(sessionId, code);
  await cdp("Page.enable");
  await cdp("Page.addScriptToEvaluateOnNewDocument", {source: STORE_INSTALL});
  await cdp("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: scale, mobile: false});
  await cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: "light"}]});
  const go = async to => { await cdp("Page.navigate", {url: to}); await waitFor(() => run("document.readyState === 'complete' && location.href !== 'about:blank'"), 10000); await sleep(900); };
  if (url) await go(url);
  const shot = async clip => Buffer.from((await cdp("Page.captureScreenshot", {format: "png", ...(clip ? {clip: {x: 0, y: 0, scale: 1, ...clip}} : {})})).data, "base64");
  return {cdp, run, go, shot};
};
const uri = png => `data:image/png;base64,${png.toString("base64")}`;

try {
  const {id} = await browser.cdp("Extensions.loadUnpacked", {path: dir}), own = `chrome-extension://${id}/`;
  const sw = await attachWorker(browser.cdp, id);
  await waitForBackground(browser, sw.sessionId);
  const address = `http://${SITE}/ferry`, site = await open(address, 720, 800);
  const adsShown = () => site.run("document.querySelectorAll('.slot > div').length");
  const tab = await browser.evaluate(sw.sessionId, `chrome.tabs.query({}).then(t => t.find(x => (x.url || "").includes("${SITE}")).id)`);
  const popup = async () => {
    const view = await open(`${own}popup.html?tab=${tab}`, 340, 600);
    const height = await view.run("Math.ceil(Math.max(...[...document.querySelectorAll('body *')].filter(e => e.checkVisibility()).map(e => e.getBoundingClientRect().bottom))) + 14");
    return {view, png: await view.shot({width: 340, height: Math.min(600, height)})};
  };
  const clean = await site.shot(), blocked = await adsShown(), on = await popup();
  await on.view.run("document.getElementById('pause').click()");
  await sleep(1800); await site.go(address);
  const cluttered = await site.shot(), allowed = await adsShown(), off = await popup();
  // The pictures must be true: every ad blocked while on, every ad back while off.
  if (blocked !== 0 || allowed !== Object.keys(ADS).length) throw new Error(`Expected 0 ads on and 3 off, saw ${blocked} and ${allowed}`);
  const warning = await (await open(`${own}warning.html?list=threats#http://${WARNED}/you-won`, 1240, 600)).shot();
  const icon = fs.readFileSync(path.join(ROOT, "docs/store/icons/128.png"));

  const CSS = `*{box-sizing:border-box}body{margin:0;width:1280px;height:800px;overflow:hidden;position:relative;background:#f4f6f8;color:#15171c;font:400 24px/1.4 -apple-system,BlinkMacSystemFont,"SF Pro Display",sans-serif}
h1{font-size:60px;line-height:1.04;letter-spacing:-.032em;font-weight:700;margin:0}p{margin:0;color:#5a606c}
.win{position:absolute;background:#fff;border-radius:14px;overflow:hidden;box-shadow:0 0 0 1px rgba(16,24,40,.09),0 30px 60px -24px rgba(16,24,40,.32)}.win img,.pop img{display:block;width:100%}
.bar{height:34px;background:#e9ecf0;display:flex;align-items:center;gap:7px;padding:0 13px}.bar i{width:10px;height:10px;border-radius:9px;background:#c6cbd2}
.pop{position:absolute;width:370px;border-radius:14px;overflow:hidden;background:#fff;box-shadow:0 0 0 1px rgba(16,24,40,.1),0 26px 54px -18px rgba(16,24,40,.36)}
.tag{position:absolute;font-size:22px;font-weight:600;color:#15171c}`;
  const win = (png, style) => `<div class="win" style="${style}"><div class="bar"><i></i><i></i><i></i></div><img src="${uri(png)}"></div>`;
  const pop = (png, style) => `<div class="pop" style="${style}"><img src="${uri(png)}"></div>`;
  const pictures = {
    "1-blocks-ads": [1280, 800, `<h1 style="position:absolute;left:64px;top:56px">Ads and trackers, blocked.</h1>
      <span class="tag" style="left:64px;top:160px;color:#5a606c">Without Flypaper</span><span class="tag" style="left:656px;top:160px">With Flypaper</span>
      ${win(cluttered, "left:64px;top:204px;width:560px;height:660px")}${win(clean, "left:656px;top:204px;width:560px;height:660px")}`],
    "2-one-click": [1280, 800, `<div style="position:absolute;left:64px;top:56px;width:1152px"><h1>Site broken? One click.</h1><p style="margin-top:14px">Flypaper turns off for that site and reloads the page.</p></div>
      ${pop(on.png, "left:160px;top:214px")}<svg style="position:absolute;left:606px;top:470px" width="68" height="28" viewBox="0 0 68 28" fill="none" stroke="#15171c" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 14h60M52 3l12 11-12 11"/></svg>${pop(off.png, "left:750px;top:214px")}`],
    "3-warns-you": [1280, 800, `<div style="position:absolute;left:64px;top:56px;width:1152px"><h1>A warning before a dangerous site.</h1><p style="margin-top:14px">Known malware and phishing sites are stopped before they load.</p></div>
      ${win(warning, "left:100px;top:216px;width:1080px")}`],
    "tile-440x280": [440, 280, `<style>body{width:440px;height:280px;display:grid;place-content:center;justify-items:center;text-align:center;background:#15171c;color:#fff}</style><img src="${uri(icon)}" width="128" height="128" style="filter:invert(1)"><b style="font-size:50px;letter-spacing:-.03em;margin-top:6px;line-height:1.15">Flypaper</b>`],
  };
  for (const [name, [width, height, body]] of Object.entries(pictures)) {
    const board = await open(null, width, height, 1);
    const {frameTree} = await board.cdp("Page.getFrameTree");
    await board.cdp("Page.setDocumentContent", {frameId: frameTree.frame.id, html: `<!doctype html><meta charset="utf-8"><style>${CSS}</style>${body}`});
    await waitFor(() => board.run("[...document.images].every(i => i.complete && i.naturalWidth)"), 10000); await sleep(200);
    fs.writeFileSync(path.join(out, `${name}.png`), await board.shot());
    console.log(`${name}.png ${width}x${height}`);
  }
} finally {
  await browser.close().catch(() => {});
  server.close(); server.closeAllConnections();
  await removeProfile(work);
}
