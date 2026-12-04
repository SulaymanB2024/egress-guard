// The lab's own pages: the fingerprint page (runs the collector as a first-party script, the worst case for a
// blocker), the page-load cost page (a typical publisher page with common trackers), and the collector files.
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {html, js, gif, send} from "./server.mjs";

const COLLECTOR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../collector");
export const PUBLISHERS = ["site-a.test", "site-b.test"];
// Headers of the latest fingerprint-page request per host: a server sees these even when scripts never run.
export const lastHeaders = new Map();

/** Request headers a server-side fingerprinter reads, as collector attributes. */
export function headerAttributes(req) {
  const h = req.headers;
  return {
    "http.userAgent": h["user-agent"] ?? null,
    "http.acceptLanguage": h["accept-language"] ?? null,
    "http.accept": h["accept"] ?? null,
    "http.acceptEncoding": h["accept-encoding"] ?? null,
    "http.headerOrder": req.rawHeaders.filter((_, i) => i % 2 === 0).map((n) => n.toLowerCase()).join(","),
    "http.clientHints": [h["sec-ch-ua"], h["sec-ch-ua-mobile"], h["sec-ch-ua-platform"]].map((v) => v ?? "").join("|"),
    "http.secGpc": h["sec-gpc"] ?? null,
    "http.dnt": h["dnt"] ?? null,
  };
}

const PAGE_SCRIPT = (headers) => `<script type="module">
import {fingerprint} from "/lab/collector/index.js";
window.__labDone = fingerprint().then((result) => { Object.assign(result.attributes, ${JSON.stringify(headers)}); return result; });
</script>`;

const LOAD_PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Lab publisher</title>
<link rel="stylesheet" href="/lab/static/site.css">
<script>window.__labDone = new Promise((r) => addEventListener("load", () => setTimeout(() => r({loaded: true}), 400)));</script>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-LAB0001"></script>
<script async src="https://connect.facebook.net/en_US/fbevents.js"></script>
<script async src="https://static.hotjar.com/c/hotjar-3141592.js?sv=6"></script>
<script async src="https://cdn.widgetly.test/widget.js"></script>
<script src="/lab/static/app.js"></script>
</head><body><h1>Local news</h1><p>${"Paragraph of article text. ".repeat(40)}</p>
<img src="/lab/static/photo-1.gif" width="320" height="180" alt=""><img src="/lab/static/photo-2.gif" width="320" height="180" alt="">
<iframe src="https://googleads.g.doubleclick.net/pagead/ads?client=ca-pub-1&slot=1" width="300" height="250"></iframe>
<img src="https://ib.adnxs.com/getuid?https%3A%2F%2Fsite-a.test" width="1" height="1" alt="">
<img src="https://px.ads.linkedin.com/collect/?pid=1&fmt=gif" width="1" height="1" alt="">
</body></html>`;

// The same article with no third parties: what the extension costs on a page with nothing to block.
const CLEAN_PAGE = LOAD_PAGE.replace(/<script async src="https:[^>]*><\/script>\n/g, "").replace(/<(iframe|img) src="https:[^>]*>(<\/iframe>)?\n/g, "");

// Tracker scripts on the cost page do what their real counterparts do first: report the page view.
const TRACKER_SCRIPTS = {
  "www.googletagmanager.com": "navigator.sendBeacon('https://www.google-analytics.com/g/collect?v=2&tid=G-LAB0001&en=page_view&dl='+encodeURIComponent(location.href));",
  "connect.facebook.net": "new Image().src='https://www.facebook.com/tr?id=1&ev=PageView&dl='+encodeURIComponent(location.href);",
  "static.hotjar.com": "fetch('https://in.hotjar.com/api/v2/client/sites/3141592/visit-data?sv=6',{method:'POST',body:'{}',keepalive:true}).catch(()=>{});",
  "cdn.widgetly.test": "new Image().src='https://cdn.widgetly.test/collect?dl='+encodeURIComponent(location.href);",
};

/** Handle lab pages and static files; returns false when the request is not ours. */
export function handleSite(req, res, url) {
  const host = url.hostname;
  if (url.pathname.startsWith("/lab/collector/")) {
    const file = path.resolve(COLLECTOR, "." + decodeURIComponent(url.pathname.slice("/lab/collector".length)));
    if (!file.startsWith(COLLECTOR + path.sep) || !/\.m?js$/.test(file) || !fs.existsSync(file)) { send(res, 404, "text/plain", "not found"); return true; }
    js(res, fs.readFileSync(file));
    return true;
  }
  if (PUBLISHERS.includes(host) && url.pathname === "/lab/fp") {
    lastHeaders.set(host, headerAttributes(req));
    html(res, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Lab fingerprint</title></head><body><p>Fingerprint collector</p>${PAGE_SCRIPT(headerAttributes(req))}</body></html>`);
    return true;
  }
  if (PUBLISHERS.includes(host) && url.pathname === "/lab/load") { html(res, LOAD_PAGE); return true; }
  if (PUBLISHERS.includes(host) && url.pathname === "/lab/load-clean") { html(res, CLEAN_PAGE); return true; }
  if (PUBLISHERS.includes(host) && url.pathname.startsWith("/lab/static/")) {
    if (url.pathname.endsWith(".css")) send(res, 200, "text/css", "body{font:16px/1.5 Georgia,serif;max-width:40rem;margin:2rem auto}img{display:block;margin:1rem 0}");
    else if (url.pathname.endsWith(".js")) js(res, "document.documentElement.dataset.app = 'ready';");
    else gif(res, {"cache-control": "max-age=3600"});
    return true;
  }
  if (TRACKER_SCRIPTS[host] && /\.js$|gtag\/js/.test(url.pathname)) { js(res, TRACKER_SCRIPTS[host]); return true; }
  return false;
}

/** Answer any other request the way a tracker endpoint would, so pages finish loading. */
export function handleFallback(req, res, url) {
  if (url.hostname === "egress-guard.invalid") { send(res, 204, "text/plain"); return; }   // the companion's /learn posts
  if (req.headers["sec-fetch-dest"] === "iframe" || req.headers["sec-fetch-dest"] === "document") { html(res, "<!doctype html><title>frame</title><p>third-party frame</p>"); return; }
  if (/\.js(\?|$)/.test(url.pathname + url.search)) { js(res, ""); return; }
  gif(res);
}
