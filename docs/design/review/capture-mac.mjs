// Renders the real Mac dashboard files against synthetic answers in headless Chrome.
// node docs/design/review/capture-mac.mjs <dashboard dir> <output dir> <prefix> [--views=overview,checks] [--widths=390,1440] [--schemes=light,dark]
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import {launch, sleep, waitFor} from "../../../tests/browser/cdp.mjs";
import {answer} from "./mac-fixtures.mjs";

const [dir, out, prefix] = process.argv.slice(2).filter((v) => !v.startsWith("--"));
const option = (name, fallback) => (process.argv.find((v) => v.startsWith(`--${name}=`))?.split("=")[1] || fallback).split(",");
const views = option("views", "overview,checks,rules,learning,activity"), widths = option("widths", "390,1440").map(Number), schemes = option("schemes", "light");
const types = {html: "text/html", js: "text/javascript", css: "text/css"};
const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  const reply = (code, type, body) => { res.writeHead(code, {"Content-Type": type,
    "Content-Security-Policy": "default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"}); res.end(body); };
  if (url.pathname.startsWith("/api/")) {
    const body = answer(url.pathname, url.searchParams);
    return reply(body ? 200 : 404, "application/json", JSON.stringify(body || {message: "Not found"}));
  }
  const file = path.join(dir, path.basename(url.pathname) || "index.html");
  fs.existsSync(file) ? reply(200, types[path.extname(file).slice(1)] || "text/plain", fs.readFileSync(file)) : reply(404, "text/plain", "");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const origin = `http://127.0.0.1:${server.address().port}/`;
fs.mkdirSync(out, {recursive: true});
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "mac-capture-"));
const chrome = launch({profile, args: ["--hide-scrollbars", "--disable-gpu"]});
let failed = 0;
try {
  await Promise.all(widths.flatMap((width) => schemes.map(async (scheme) => {
    const {targetId} = await chrome.cdp("Target.createTarget", {url: "about:blank", background: true});
    const {sessionId} = await chrome.cdp("Target.attachToTarget", {targetId, flatten: true});
    await chrome.cdp("Page.enable", {}, sessionId);
    await chrome.cdp("Emulation.setDeviceMetricsOverride", {width, height: width < 600 ? 844 : 900, deviceScaleFactor: width < 600 ? 2 : 1, mobile: false}, sessionId);
    await chrome.cdp("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}, {name: "prefers-reduced-motion", value: "reduce"}]}, sessionId);
    await chrome.cdp("Page.addScriptToEvaluateOnNewDocument", {source: `window.__errors=[];addEventListener('error',e=>__errors.push(e.message));addEventListener('securitypolicyviolation',e=>__errors.push('CSP '+e.violatedDirective+' '+e.blockedURI));sessionStorage.setItem('mac-protection-session','${"A".repeat(43)}')`}, sessionId);
    await chrome.cdp("Page.navigate", {url: origin}, sessionId);
    const ev = (x) => chrome.evaluate(sessionId, x);
    if (!await waitFor(() => ev("!document.getElementById('dashboard')?.hidden && document.querySelectorAll('.destination').length>0"), 15000, 80)) throw new Error("dashboard did not load");
    for (const view of views) {
      await ev(`navigate('${view}')`); await sleep(350);
      const m = await ev("({overflow:document.documentElement.scrollWidth-innerWidth,errors:__errors,h:document.documentElement.scrollHeight})");
      if (m.overflow > 0 || m.errors.length) { failed++; console.log("PROBLEM", view, width, scheme, JSON.stringify(m)); }
      const {data} = await chrome.cdp("Page.captureScreenshot", {format: "png", captureBeyondViewport: true, clip: {x: 0, y: 0, width, height: Math.min(m.h, 2600), scale: 1}}, sessionId);
      fs.writeFileSync(path.join(out, `${prefix}-${view}-${width}-${scheme}.png`), Buffer.from(data, "base64"));
    }
  })));
} finally { chrome.kill?.(); await chrome.close?.(); server.close(); fs.rmSync(profile, {recursive: true, force: true, maxRetries: 10, retryDelay: 200}); }
console.log(failed ? failed + " problems" : "clean"); process.exit(failed ? 1 : 0);
